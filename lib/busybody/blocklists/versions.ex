defmodule Busybody.Blocklists.Versions do
  @moduledoc """
  The stored contents of the blocklists, and their changes.

  `Busybody.Blocklists.Contents` decides what is on a list. A job computes that when something may
  have changed. What a person takes off leaves at once, in the transaction of the action.

  Everything here locks the list first. So a computation sees every removal that was committed before
  it, and a removal that comes during one waits for it and then takes its value out.
  """

  import Ecto.Query

  alias Busybody.Blocklists.{Blocklist, ComputeWorker, Contents, Row, Version}
  alias Busybody.Intel
  alias Busybody.Intel.Inet
  alias Busybody.Repo

  @timeout :timer.minutes(5)
  # For clients that still read the version before.
  @kept_minutes 10
  @page_size 5_000
  @few_values 100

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
  @spec enqueue(Ecto.Queryable.t(), Version.cause()) :: :ok
  def enqueue(blocklists \\ Blocklist, cause) do
    # The lock is held until the change that asks for this is committed. Without it, a job that waits
    # for another change could run too early, and miss this one.
    each_locked(blocklists, fn blocklist ->
      Oban.insert!(ComputeWorker.new(%{blocklist_id: blocklist.id, cause: cause}))
    end)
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

  @doc "Stores what is on the blocklists as of `now`. Without a difference, nothing changes."
  @spec compute(Ecto.Queryable.t(), Version.cause(), DateTime.t()) :: :ok
  def compute(blocklists \\ Blocklist, cause, now),
    do: each_locked(blocklists, &replace(&1, cause, now))

  @doc """
  Takes off the blocklists what false positives, the allowlist and excludes keep off, after `values`
  were added to those.
  """
  @spec remove_refused(Ecto.Queryable.t(), Version.cause(), [Busybody.Blocklists.value()]) :: :ok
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

  defp replace(blocklist, cause, now) do
    next = from n in "blocklist_next", where: n.blocklist_id == ^blocklist.id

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

    {removed, _} =
      blocklist |> current() |> without(next) |> Repo.update_all(set: removed(blocklist))

    {updated, _} =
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

    Repo.delete_all(
      from n in next, join: r in ^current(blocklist), on: n.type == r.type and n.value == r.value
    )

    fields = Row.__schema__(:fields) -- [:removed]
    {added, _} = Repo.insert_all(Row, from(n in next, select: map(n, ^fields)))
    Repo.delete_all(next)
    Repo.query!("SET LOCAL enable_nestloop = on")

    cond do
      added + removed > 0 or blocklist.version == 0 -> save(blocklist, cause, added, removed)
      updated > 0 -> change(blocklist, rows_changed_at: changed_at(blocklist))
      true -> :unchanged
    end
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
    {count, _} = Repo.update_all(rows, set: removed(blocklist))
    if count > 0, do: save(blocklist, cause, 0, count)
  end

  defp removed(blocklist), do: [removed: blocklist.version + 1]

  defp save(blocklist, cause, added, removed) do
    now = changed_at(blocklist)
    number = blocklist.version + 1

    Repo.insert!(%Version{
      blocklist_id: blocklist.id,
      number: number,
      cause: cause,
      size: Repo.aggregate(current(blocklist), :count),
      added: added,
      removed: removed,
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
