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
    Held,
    Row,
    Version
  }

  alias Busybody.Intel
  alias Busybody.Intel.{Inet, Observable, SourceReport}
  alias Busybody.Repo
  alias Busybody.Sources.{FetchRun, Source}

  @timeout :timer.minutes(5)
  # For clients that still read the version before.
  @kept_minutes 10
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

  @doc """
  Queues a computation after a person saw `numbers` and confirmed them: the size of the blocklist, and
  for a held change what it adds and removes.
  """
  @spec confirm(Blocklist.t(), Cause.t(), map()) :: :ok
  def confirm(%Blocklist{id: id}, cause, numbers) do
    confirmed = struct!(Confirmed, numbers)
    each_locked(where(Blocklist, id: ^id), &enqueue_locked(&1, cause, confirmed: confirmed))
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
           {change, _apart} = changes(blocklist, next, nil)
           coming = Contents.without_own(without(next, current(blocklist)))

           %{
             seen: change |> Map.delete(:on_purpose) |> Map.put(:at, at),
             sources: by_source(coming, now),
             added: shown(coming),
             removed: blocklist |> leaving(next) |> shown()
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
      DateTime.diff(DateTime.utc_now(), read_at, :minute) >= @kept_minutes ->
        raise "a blocklist was read for more than #{@kept_minutes} minutes"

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

  @doc "Deletes the rows that left a blocklist more than #{@kept_minutes} minutes ago."
  @spec prune(DateTime.t()) :: non_neg_integer()
  def prune(now) do
    until = DateTime.add(now, -@kept_minutes, :minute)

    {count, _} =
      Repo.delete_all(
        from r in Row,
          join: v in Version,
          on: v.blocklist_id == r.blocklist_id and v.number == r.removed,
          where: v.inserted_at < ^until
      )

    count
  end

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
      {change, apart} = changes(blocklist, next, source)
      hour = last_hour(blocklist)

      case Breaker.judge(blocklist, change, hour, last_fetch(), DateTime.utc_now()) do
        :held -> hold(blocklist, change, apart, next, source)
        :usual -> replace_all(blocklist, next, change)
        :confirmed -> replace_all(blocklist, next, @nothing)
      end
    end)

    change(blocklist, waiting: [], confirmed: nil)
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

    # PostgreSQL doesn't know how much was just stored. If it took it for a few rows, it would compare
    # every row with every other.
    Repo.query!("SET LOCAL enable_nestloop = off")
    result = work.(next)
    Repo.delete_all(next)
    Repo.query!("SET LOCAL enable_nestloop = on")
    result
  end

  defp replace_all(blocklist, next, counted) do
    removed = remove(blocklist, leaving(blocklist, next))
    updated = update_dates(blocklist, next)
    added = add(blocklist, next, next)

    cond do
      blocklist.version == 0 -> save(blocklist, blocklist.waiting, added, removed, @nothing)
      added + removed > 0 -> save(blocklist, blocklist.waiting, added, removed, counted)
      updated > 0 -> change(blocklist, rows_changed_at: changed_at(blocklist))
      true -> :unchanged
    end

    change(blocklist, held: nil)
  end

  # Apart are the values that come or leave because of what a person did.
  defp changes(blocklist, next, source) do
    coming = without(next, current(blocklist))
    leaving = leaving(blocklist, next)
    apart = %{coming: on_purpose(coming, source), leaving: withdrawn(leaving, source)}

    on_purpose = count(apart.coming)

    change = %{
      size: count(next),
      on_purpose: on_purpose,
      added: count(coming) - on_purpose,
      removed: count(leaving) - count(apart.leaving)
    }

    {change, apart}
  end

  defp leaving(blocklist, next), do: blocklist |> current() |> without(next)

  defp on_purpose(rows, {:restoring, source_id}),
    do: from(r in rows, where: exists(Contents.own()) or exists(reported(source_id)))

  defp on_purpose(rows, _source), do: from(r in rows, where: exists(Contents.own()))

  defp withdrawn(rows, {:withdrawal, source_id}),
    do: from(r in rows, where: exists(reported(source_id)))

  defp withdrawn(rows, _source), do: where(rows, false)

  defp reported(source_id) do
    from o in Observable,
      join: r in SourceReport,
      on: r.observable_id == o.id and r.source_id == ^source_id,
      where: o.type == parent_as(:item).type and o.value == parent_as(:item).value
  end

  defp count(rows), do: Repo.aggregate(rows, :count)

  defp last_hour(blocklist) do
    since = DateTime.add(DateTime.utc_now(), -1, :hour)

    counted =
      Repo.one!(
        from v in Version,
          where: v.blocklist_id == ^blocklist.id and v.inserted_at > ^since,
          select: %{
            added: type(coalesce(sum(v.counted_added), 0), :integer),
            removed: type(coalesce(sum(v.counted_removed), 0), :integer)
          }
      )

    Map.put(counted, :size, size(blocklist))
  end

  defp last_fetch, do: Repo.aggregate(FetchRun, :max, :finished_at)

  defp hold(%Blocklist{held: before} = blocklist, change, apart, next, source) do
    removed = remove(blocklist, apart.leaving)
    added = add(blocklist, next, on_purpose(next, source))
    if added + removed > 0, do: save(blocklist, blocklist.waiting, added, removed, @nothing)

    now = DateTime.utc_now()
    change = Map.delete(change, :on_purpose)

    held =
      struct!(Held, change)
      |> Map.merge(%{
        since: if(before, do: before.since, else: now),
        computed_at: now,
        causes: Enum.uniq(if(before, do: before.causes, else: []) ++ blocklist.waiting),
        expected: blocklist.confirmed && blocklist.confirmed.size
      })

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
  defp without(rows, others) do
    same =
      from o in others,
        where: o.type == parent_as(:item).type and o.value == parent_as(:item).value,
        select: true

    from r in rows, where: not exists(same)
  end

  defp close(blocklist, rows, cause) do
    removed = remove(blocklist, rows)
    if removed > 0, do: save(blocklist, [cause], 0, removed, @nothing)
  end

  defp save(blocklist, causes, added, removed, counted) do
    now = changed_at(blocklist)
    number = blocklist.version + 1

    Repo.insert!(%Version{
      blocklist_id: blocklist.id,
      number: number,
      causes: causes,
      size: count(current(blocklist)),
      added: added,
      removed: removed,
      counted_added: counted.added,
      counted_removed: counted.removed,
      inserted_at: now
    })

    change(blocklist, version: number, values_changed_at: now, rows_changed_at: now)
  end

  defp change(blocklist, changes),
    do: Repo.update_all(where(Blocklist, id: ^blocklist.id), set: changes)

  # Later than the change before, also when the clock was set back: for a client, the same time means
  # the same list.
  defp changed_at(%Blocklist{rows_changed_at: nil}), do: DateTime.utc_now()

  defp changed_at(%Blocklist{rows_changed_at: before}),
    do: Enum.max([DateTime.utc_now(), DateTime.add(before, 1, :microsecond)], DateTime)
end
