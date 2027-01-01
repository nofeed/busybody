defmodule Busybody.Blocklists.Versions do
  @moduledoc """
  The stored contents of the blocklists, and their changes.

  `Busybody.Blocklists.Contents` decides what is on a list. A job computes that when something may
  have changed. What a person takes off leaves at once, in the transaction of the action.

  Everything here locks the list first. So a computation sees every removal that was committed before
  it, and a removal that comes during one waits for it and then takes its value out.
  """

  import Ecto.Query

  alias Busybody.Audit

  alias Busybody.Blocklists.{
    Blocklist,
    Breaker,
    Cause,
    ComputeWorker,
    Confirmed,
    Contents,
    Entry,
    Held,
    Row,
    Version
  }

  alias Busybody.Intel
  alias Busybody.Intel.{Inet, Observable, SourceReport}
  alias Busybody.Repo
  alias Busybody.Sources.{FetchRun, Source}

  @timeout :timer.minutes(5)
  @pull_minutes 10
  @kept_days 90
  @recent 20
  @page_size 5_000
  @few_values 100
  @shown 100
  @nothing %{added: 0, removed: 0}

  @doc "Runs an action that takes values off, or changes a blocklist: it may wait for a computation."
  @spec transact((-> {:ok, result} | {:error, reason})) :: {:ok, result} | {:error, reason}
        when result: var, reason: var
  def transact(action) do
    Repo.transact(
      fn ->
        Repo.put_time_limit("statement_timeout", @timeout)
        action.()
      end,
      timeout: @timeout
    )
  end

  @doc "Queues a computation of each of the blocklists. One that already waits is enough."
  @spec enqueue(Ecto.Queryable.t(), Cause.t()) :: :ok
  def enqueue(blocklists \\ Blocklist, cause) do
    # The lock is held until the change that asks for this is committed. Without it, a job that waits
    # for another change could run too early, and miss this one.
    each_locked(blocklists, &enqueue_locked(&1, cause, []))
  end

  @doc "Queues a computation after a person accepted a held change, of which they saw `seen`."
  @spec accept(Blocklist.t(), map()) :: :ok
  def accept(%Blocklist{id: id}, seen) do
    confirmed = struct!(Confirmed, Map.delete(seen, :added))
    each_locked(where(Blocklist, id: ^id), &enqueue_locked(&1, :acceptance, confirmed: confirmed))
  end

  @doc """
  Queues a computation after a person saved the filter, and saw that it selects `size` values. That
  confirms the size, unless a change is held.
  """
  @spec save_filter(Blocklist.t(), size :: non_neg_integer()) :: :ok
  def save_filter(%Blocklist{id: id}, size) do
    each_locked(where(Blocklist, id: ^id), fn blocklist ->
      changes =
        if held = blocklist.held,
          do: [held: %{held | filter_saved: true}],
          else: [confirmed: %Confirmed{at: DateTime.utc_now(), size: size}]

      enqueue_locked(blocklist, :edit, changes)
    end)
  end

  defp enqueue_locked(blocklist, cause, changes) do
    change(blocklist, [waiting: Enum.uniq(blocklist.waiting ++ [cause])] ++ changes)
    Oban.insert!(ComputeWorker.new(%{blocklist_id: blocklist.id}))
  end

  @doc "Queues the blocklists that hold expired values, or were never computed."
  @spec enqueue_expired(DateTime.t()) :: :ok
  def enqueue_expired(now) do
    expired =
      from r in Contents.without_own(from r in Row, as: :item, where: is_nil(r.removed)),
        where: r.blocklist_id == parent_as(:blocklist).id and r.expires_at <= ^now

    enqueue(
      from(b in Blocklist, as: :blocklist, where: b.version == 0 or exists(expired)),
      :expiry
    )
  end

  @doc """
  Stores what is on the blocklists as of `now`, or holds the change when
  `Busybody.Blocklists.Breaker` says so. Without a difference, nothing changes.
  """
  @spec compute(Ecto.Queryable.t(), DateTime.t()) :: :ok
  def compute(blocklists \\ Blocklist, now), do: each_locked(blocklists, &replace(&1, nil, now))

  @doc """
  Computes the blocklist if its values may have changed since the last computation. Before somebody
  changes the filter: what they confirm must not cover values that came before.
  """
  @spec compute_waiting(Blocklist.t(), DateTime.t()) :: :ok
  def compute_waiting(%Blocklist{id: id}, now) do
    each_locked(where(Blocklist, id: ^id), fn blocklist ->
      causes = waiting_causes(blocklist)
      if causes != [], do: replace(%{blocklist | waiting: causes}, nil, now)
    end)
  end

  @doc """
  How many values `compute_waiting/2` would add and remove, and whether it would hold that. Nil when
  nothing waits, or a change is held already.
  """
  @spec waiting(Blocklist.t(), DateTime.t()) ::
          %{values: pos_integer(), held?: boolean()} | nil
  def waiting(%Blocklist{} = blocklist, now) do
    {:ok, waiting} =
      transact(fn ->
        {:ok,
         if waiting_causes(blocklist) != [] do
           with_next(blocklist, now, fn next ->
             {{verdict, _why}, change, _rows} = judge(blocklist, next, nil)
             values = change.added + change.removed
             if values > 0, do: %{values: values, held?: verdict == :held}
           end)
         end}
      end)

    waiting
  end

  # Also of work that still runs, which queues a computation only at its end.
  defp waiting_causes(%Blocklist{held: nil, waiting: waiting}) do
    fetch = if Repo.exists?(FetchRun.running()), do: [:fetch], else: []
    Enum.uniq(waiting ++ fetch ++ Intel.rescoring())
  end

  defp waiting_causes(_held), do: []

  @doc "Computes the blocklists after a source was withdrawn or restored, which holds none of its values."
  @spec compute_source({:withdrawal | :restoring, source_id :: integer()}, DateTime.t()) :: :ok
  def compute_source({cause, _source_id} = source, now) do
    each_locked(Blocklist, fn blocklist ->
      replace(%{blocklist | waiting: Enum.uniq(blocklist.waiting ++ [cause])}, source, now)
    end)
  end

  @doc """
  What a computation as of `now` would change: the numbers that `Busybody.Blocklists.accept/4` takes,
  how many of the added values each source reports, and the first #{@shown} added and removed.
  """
  @spec preview(Blocklist.t(), DateTime.t()) :: %{
          seen: map(),
          sources: [{name :: String.t(), count :: pos_integer()}],
          added: [Busybody.Blocklists.value()],
          removed: [Busybody.Blocklists.value()]
        }
  def preview(%Blocklist{} = blocklist, now) do
    {:ok, preview} =
      transact(fn ->
        at = DateTime.utc_now()

        {:ok,
         with_next(blocklist, now, fn next ->
           {change, rows} = changes(blocklist, next, nil)

           %{
             seen: change |> Map.delete(:on_purpose) |> Map.put(:at, at),
             sources: by_source(rows.added, now),
             added: shown(rows.added),
             removed: shown(rows.removed)
           }
         end)}
      end)

    preview
  end

  defp by_source(rows, now) do
    Repo.all(
      from i in rows,
        join: o in Observable,
        on: o.type == i.type and o.value == i.value,
        join: r in subquery(SourceReport.live(now)),
        on: r.observable_id == o.id,
        join: s in Source,
        on: s.id == r.source_id,
        group_by: [s.id, s.name],
        order_by: [desc: count(), asc: s.name],
        select: {s.name, count()}
    )
  end

  defp shown(rows) do
    Repo.all(
      from r in rows,
        order_by: [r.type, r.value],
        limit: @shown,
        select: %{
          type: type(r.type, ^Row.__schema__(:type, :type)),
          value: r.value
        }
    )
  end

  @spec size(Blocklist.t()) :: non_neg_integer()
  def size(%Blocklist{id: id, version: version}),
    do:
      Repo.one(
        from v in Version, where: v.blocklist_id == ^id and v.number == ^version, select: v.size
      ) || 0

  @doc """
  Takes off the blocklists what false positives, the allowlist and excludes keep off, after `values`
  were added to those.
  """
  @spec remove_refused(Ecto.Queryable.t(), Cause.t(), [Busybody.Blocklists.value()]) :: :ok
  def remove_refused(blocklists \\ Blocklist, cause, values) do
    each_locked(blocklists, fn blocklist ->
      rows = blocklist |> current() |> near(values)
      close(blocklist, Contents.refused(blocklist, rows), cause)
    end)
  end

  # Only for speed: the rows that one of a few values could keep off, and some more. `Contents` checks
  # them. For many values, checking every row is faster.
  defp near(rows, values) when length(values) > @few_values, do: rows

  defp near(rows, values) do
    ips = for %{type: type, value: value} <- values, ip = Intel.ip(type, value), do: ip
    subdomains = for %{type: :domain, value: value} <- values, do: "%." <> value

    from r in rows,
      where:
        r.value in ^Enum.map(values, & &1.value) or
          fragment("? && ANY (?)", r.ip, type(^ips, {:array, Inet})) or
          (r.type == :domain and fragment("? LIKE ANY (?)", r.value, ^subdomains))
  end

  @doc "Takes a value off a blocklist, unless its filter or its own values still select it."
  @spec remove_unlisted(Blocklist.t(), Busybody.Blocklists.value(), DateTime.t()) :: :ok
  def remove_unlisted(%Blocklist{id: id}, %{type: type, value: value}, now) do
    each_locked(where(Blocklist, id: ^id), fn blocklist ->
      rows = where(current(blocklist), type: ^type, value: ^value)
      close(blocklist, without(rows, Contents.query(blocklist, now)), :edit)
    end)
  end

  def page_size, do: @page_size

  @doc false
  def page(%Blocklist{id: id, version: version}, last, read_at) do
    rows =
      from(r in Row,
        where: r.blocklist_id == ^id,
        where: r.added <= ^version and (is_nil(r.removed) or r.removed > ^version),
        order_by: [r.type, r.value],
        limit: @page_size,
        select: map(r, [:type, :value, :score, :last_seen, :expires_at])
      )
      |> following(last)
      |> Repo.all()

    # After the query, which may have waited for a connection.
    cond do
      DateTime.diff(DateTime.utc_now(), read_at, :minute) >= @pull_minutes ->
        raise "a blocklist was read for more than #{@pull_minutes} minutes"

      length(rows) < @page_size and not Repo.exists?(where(Blocklist, id: ^id)) ->
        raise "a blocklist was deleted while it was read"

      true ->
        rows
    end
  end

  defp following(rows, nil), do: rows

  defp following(rows, %{type: type, value: value}) do
    from r in rows,
      where: fragment("(?, ?) > (?, ?)", r.type, r.value, ^Atom.to_string(type), ^value)
  end

  @doc "The last #{@recent} changes of the blocklist in #{@kept_days} days, newest first."
  @spec recent(Blocklist.t()) :: [Version.t()]
  def recent(%Blocklist{id: id}) do
    Repo.all(
      from v in Version,
        where: v.blocklist_id == ^id and v.inserted_at >= ^kept_since(DateTime.utc_now()),
        order_by: [desc: v.number],
        limit: @recent
    )
  end

  @doc "The first #{@shown} values that a change added, and that it removed."
  @spec values(Version.t()) :: %{
          added: [Busybody.Blocklists.value()],
          removed: [Busybody.Blocklists.value()]
        }
  def values(%Version{blocklist_id: id, number: number}) do
    rows = where(Row, blocklist_id: ^id)
    %{added: shown(where(rows, added: ^number)), removed: shown(where(rows, removed: ^number))}
  end

  @doc """
  Deletes the changes older than #{@kept_days} days, and the rows that left with them. The last change
  of a blocklist stays: it has the size of the list.
  """
  @spec prune(DateTime.t()) :: non_neg_integer()
  def prune(now) do
    old = where(Version, [v], v.inserted_at < ^kept_since(now))

    {:ok, count} =
      transact(fn ->
        {count, _} =
          Repo.delete_all(
            from r in Row,
              join: v in ^old,
              on: v.blocklist_id == r.blocklist_id and v.number == r.removed
          )

        Repo.delete_all(
          from v in old,
            join: b in Blocklist,
            on: b.id == v.blocklist_id,
            where: v.number < b.version
        )

        {:ok, count}
      end)

    count
  end

  defp kept_since(now), do: DateTime.add(now, -@kept_days, :day)

  # In the order of their ids, so that two transactions never wait for each other.
  defp each_locked(blocklists, work) do
    for id <- Repo.all(from b in blocklists, order_by: b.id, select: b.id) do
      {:ok, _result} =
        transact(fn ->
          locked = from b in Blocklist, where: b.id == ^id, lock: "FOR NO KEY UPDATE"
          {:ok, if(blocklist = Repo.one(locked), do: work.(blocklist))}
        end)
    end

    :ok
  end

  defp current(blocklist),
    do: from(r in Row, as: :item, where: r.blocklist_id == ^blocklist.id and is_nil(r.removed))

  defp replace(blocklist, source, now) do
    with_next(blocklist, now, fn next ->
      {{verdict, why}, change, rows} = judge(blocklist, next, source)

      if why in [:late, :added, :removed] do
        details = Map.put(change, :why, why)
        Audit.log!(:busybody, "blocklist.accept_void", blocklist.slug, details)
      end

      accepted? = verdict == :confirmed and blocklist.confirmed.digest != nil
      if accepted? or Repo.exists?(rows.withdrawn), do: restart_count(blocklist)

      case verdict do
        :held -> hold(blocklist, change, why, rows, next)
        :usual -> replace_all(blocklist, next, change)
        :confirmed -> replace_all(blocklist, next, @nothing)
      end
    end)

    change(blocklist, waiting: [], confirmed: nil)
  end

  defp judge(blocklist, next, source) do
    {change, rows} = changes(blocklist, next, source)
    verdict = Breaker.judge(blocklist, change, past(blocklist), DateTime.utc_now())
    {verdict, Map.drop(change, [:on_purpose, :digest]), rows}
  end

  defp with_next(blocklist, now, work) do
    next = from n in "blocklist_next", as: :item, where: n.blocklist_id == ^blocklist.id

    Repo.insert_all(
      "blocklist_next",
      from(c in Contents.query(blocklist, now),
        select: %{
          blocklist_id: type(^blocklist.id, :integer),
          added: type(^(blocklist.version + 1), :integer),
          type: c.type,
          value: c.value,
          ip: c.ip,
          score: c.score,
          last_seen: c.last_seen,
          expires_at: c.expires_at
        }
      )
    )

    without_nested_loops(fn ->
      result = work.(next)
      Repo.delete_all(next)
      result
    end)
  end

  # PostgreSQL doesn't know how much was just stored. If it took it for a few rows, it would compare
  # every row with every other. Before version 18, it then takes even a small query for a costly
  # one, and would compile it first.
  defp without_nested_loops(work) do
    Repo.query!("SET LOCAL enable_nestloop = off")
    Repo.query!("SET LOCAL jit = off")
    result = work.()
    Repo.query!("SET LOCAL enable_nestloop TO DEFAULT")
    Repo.query!("SET LOCAL jit TO DEFAULT")
    result
  end

  defp replace_all(blocklist, next, counted) do
    removed = remove(blocklist, blocklist |> current() |> without(next))
    updated = update_dates(blocklist, next)
    added = add(blocklist, next, next)

    cond do
      blocklist.version == 0 or added + removed > 0 ->
        save(blocklist, blocklist.waiting, added, removed, counted)

      updated > 0 ->
        change(blocklist, rows_changed_at: changed_at(blocklist))

      true ->
        :unchanged
    end

    change(blocklist, held: nil)
  end

  # The rows that are added and removed, apart from those that come or leave because of what a person
  # did.
  defp changes(blocklist, next, source) do
    coming = without(next, current(blocklist))
    leaving = blocklist |> current() |> without(next)
    chosen = chosen(blocklist, source)
    withdrawn = withdrawn(source)

    rows = %{
      added: without(coming, chosen),
      chosen: among(next, chosen),
      removed: without(leaving, withdrawn),
      withdrawn: among(leaving, withdrawn)
    }

    {added, digest} = count_and_digest(rows.added)

    change = %{
      size: count(next),
      on_purpose: count(coming) - added,
      added: added,
      digest: digest,
      removed: count(rows.removed)
    }

    {change, rows}
  end

  # Joined, and not an EXISTS for each of the two: with an OR between them, PostgreSQL may read a large
  # source again for every row.
  defp chosen(blocklist, {:restoring, source_id}) do
    fields = [:type, :value]
    reported = from o in reported(source_id), select: map(o, ^fields)
    own = from e in chosen(blocklist, nil), select: map(e, ^fields), union_all: ^reported
    from(v in subquery(own))
  end

  defp chosen(blocklist, _source),
    do: from(e in Entry, where: e.blocklist_id == ^blocklist.id and e.kind == :include)

  defp withdrawn({:withdrawal, source_id}), do: reported(source_id)
  defp withdrawn(_source), do: where(Observable, false)

  defp reported(source_id) do
    from o in Observable,
      join: r in SourceReport,
      on: r.observable_id == o.id and r.source_id == ^source_id
  end

  defp count(rows), do: Repo.aggregate(rows, :count)

  # A hash of each value first, so that no value can look like two.
  defp count_and_digest(rows) do
    Repo.one!(
      from r in rows,
        select:
          {count(),
           fragment(
             """
             encode(sha256(coalesce(string_agg(
               sha256(convert_to(? || ' ' || ?, 'UTF8')), ''::bytea
               ORDER BY ? COLLATE "C", ? COLLATE "C"
             ), '')), 'hex')
             """,
             r.type,
             r.value,
             r.type,
             r.value
           )}
    )
  end

  defp past(blocklist) do
    counted = &counted(since(blocklist, &1))
    %{size: size(blocklist), hour: counted.(1), day: counted.(24)}
  end

  defp since(blocklist, hours) do
    since = DateTime.add(DateTime.utc_now(), -hours, :hour)
    from v in Version, where: v.blocklist_id == ^blocklist.id and v.inserted_at > ^since
  end

  defp counted(versions) do
    Repo.one!(
      from v in versions,
        select: %{
          added: type(coalesce(sum(v.counted_added), 0), :integer),
          removed: type(coalesce(sum(v.counted_removed), 0), :float)
        }
    )
  end

  # Otherwise what an admin has just accepted or taken back would hold every later change of the day.
  defp restart_count(blocklist) do
    Repo.update_all(where(Version, blocklist_id: ^blocklist.id),
      set: [counted_added: 0, counted_removed: 0]
    )
  end

  # After version `number`, which a person made. What it took off was not added any more, and what it
  # brought back was not removed. Otherwise the next small change would be held, or a large one not.
  defp recount(blocklist, number) do
    day = where(since(blocklist, 24), [v], v.number < ^number)
    rows = where(Row, blocklist_id: ^blocklist.id)
    gone = where(rows, removed: ^number)

    if first = Repo.one(select(day, [v], min(v.number))) do
      last_removed =
        from r in rows,
          join: n in ^where(rows, added: ^number),
          on: n.type == r.type and n.value == r.value,
          where: r.removed < ^number,
          distinct: [r.type, r.value],
          order_by: [desc: r.removed],
          select: %{number: r.removed}

      undo(day, :counted_added, select(gone, [r], %{number: r.added}))
      undo(day, :counted_removed, last_removed)

      # Nobody can say which of the values that left before would be among those that stay now. So
      # they count in the same share as the values that were there with them.
      left = count(where(rows, [r], r.added < ^first and is_nil(r.removed)))
      taken = count(where(gone, [r], r.added < ^first))

      if taken > 0 do
        share = left / (left + taken)

        day
        |> update([v], set: [counted_removed: v.counted_removed * ^share])
        |> Repo.update_all([])
      end
    end
  end

  defp undo(versions, field, undone) do
    counts =
      from u in subquery(undone), group_by: u.number, select: %{number: u.number, n: count()}

    versions
    |> join(:inner, [v], u in subquery(counts), on: u.number == v.number)
    |> update([v, u], set: [{^field, fragment("greatest(? - ?, 0)", field(v, ^field), u.n)}])
    |> Repo.update_all([])
  end

  defp hold(%Blocklist{held: before} = blocklist, change, why, rows, next) do
    removed = remove(blocklist, rows.withdrawn)
    added = add(blocklist, next, rows.chosen)
    if added + removed > 0, do: save(blocklist, blocklist.waiting, added, removed, @nothing)

    now = DateTime.utc_now()

    held =
      struct!(before || %Held{since: now, causes: []}, change)
      |> Map.merge(%{computed_at: now, expected: nil})
      |> Map.update!(:causes, &Enum.uniq(&1 ++ blocklist.waiting))

    held =
      case why do
        nil -> held
        :other_size -> %{held | expected: blocklist.confirmed.size}
        void -> %{held | void: void}
      end

    change(blocklist, held: held)

    if before == nil do
      details = Map.put(change, :causes, held.causes)
      Audit.log!(:busybody, "blocklist.hold", blocklist.slug, details)
      :telemetry.execute([:busybody, :blocklist, :hold], change, %{blocklist: blocklist})
    end
  end

  defp remove(blocklist, rows) do
    {count, _} = Repo.update_all(rows, set: [removed: blocklist.version + 1])
    count
  end

  defp update_dates(blocklist, next) do
    {count, _} =
      Repo.update_all(
        from(r in current(blocklist),
          join: n in ^next,
          on: n.type == r.type and n.value == r.value,
          where:
            fragment(
              "(?, ?, ?) IS DISTINCT FROM (?, ?, ?)",
              r.score,
              r.last_seen,
              r.expires_at,
              n.score,
              n.last_seen,
              n.expires_at
            ),
          update: [set: [score: n.score, last_seen: n.last_seen, expires_at: n.expires_at]]
        ),
        []
      )

    count
  end

  # Inserting with a join would look each value up among the rows it has just inserted.
  defp add(blocklist, next, rows) do
    Repo.delete_all(
      from n in next, join: r in ^current(blocklist), on: n.type == r.type and n.value == r.value
    )

    fields = Row.__schema__(:fields) -- [:removed]
    {count, _} = Repo.insert_all(Row, from(n in rows, select: map(n, ^fields)))
    count
  end

  # Of `rows`, named `:item`, those whose value is not in `others`.
  defp without(rows, others), do: from(r in rows, where: not exists(same(others)))

  defp among(rows, others), do: from(r in rows, where: exists(same(others)))

  defp same(others) do
    from o in others,
      where: o.type == parent_as(:item).type and o.value == parent_as(:item).value,
      select: true
  end

  defp close(blocklist, rows, cause) do
    removed = without_nested_loops(fn -> remove(blocklist, rows) end)
    if removed > 0, do: save(blocklist, [cause], 0, removed, @nothing)
  end

  defp save(blocklist, causes, added, removed, counted) do
    now = changed_at(blocklist)
    number = blocklist.version + 1

    size = count(current(blocklist))

    Repo.insert!(%Version{
      blocklist_id: blocklist.id,
      number: number,
      causes: causes,
      size: size,
      added: added,
      removed: removed,
      counted_added: counted.added,
      counted_removed: counted.removed / 1,
      inserted_at: now
    })

    if counted == @nothing, do: recount(blocklist, number)

    change(blocklist,
      version: number,
      values_changed_at: now,
      rows_changed_at: now,
      filling_until: filling_until(blocklist.filling_until, size, now)
    )
  end

  defp filling_until(nil, 0, _now), do: nil
  defp filling_until(nil, _size, now), do: DateTime.add(now, 1, :day)
  defp filling_until(until, 0, now), do: Enum.min([until, now], DateTime)
  defp filling_until(until, _size, _now), do: until

  defp change(blocklist, changes),
    do: Repo.update_all(where(Blocklist, id: ^blocklist.id), set: changes)

  # Later than the change before, also when the clock was set back: for a client, the same time means
  # the same list.
  defp changed_at(%Blocklist{rows_changed_at: nil}), do: DateTime.utc_now()

  defp changed_at(%Blocklist{rows_changed_at: before}),
    do: Enum.max([DateTime.utc_now(), DateTime.add(before, 1, :microsecond)], DateTime)
end
