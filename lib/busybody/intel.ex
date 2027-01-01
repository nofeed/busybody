defmodule Busybody.Intel do
  @moduledoc "Observables, and what the sources report about them."

  import Ecto.Query

  alias Busybody.Accounts.Scope
  alias Busybody.Audit
  alias Busybody.Blocklists.{Cause, Versions}

  alias Busybody.Intel.{
    FalsePositive,
    Inet,
    Normalise,
    Observable,
    RescoreSourceWorker,
    RescoreWorker,
    Score,
    SourceReport,
    TLP
  }

  alias Busybody.{Repo, Stix, Storable}
  alias Busybody.Sources.{Source, SourceObject}

  @batch_size 1_000
  # For the wait and the work together: in a transaction, only its own timeout counts.
  @scoring_timeout :timer.seconds(75)
  @max_description 500
  # Of a bigint: PostgreSQL can't look up a larger one.
  @max_id 2 ** 63 - 1
  @day_seconds 86_400

  @host_bits "of a network written as one of its hosts"
  @not_public "of an address that is not public"
  @too_large "of a network too large for this source"

  # A withdrawn source's reports count as expired from then on. LEAST ignores a NULL.
  defmacrop counts_until(report, source) do
    quote do
      type(
        fragment("LEAST(?, ?)", unquote(report).expires_at, unquote(source).withdrawn_at),
        :utc_datetime_usec
      )
    end
  end

  @typedoc """
  One entry of a feed. What it leaves out comes from the source. Hashes of one file share a
  `sample`, and must follow each other: they are linked, and scored together.
  """
  @type entry :: %{
          :type => Normalise.type(),
          :value => String.t(),
          :raw => map(),
          optional(:confidence) => 0..100,
          optional(:tlp) => TLP.t(),
          optional(:labels) => [String.t()],
          optional(:description) => String.t(),
          optional(:first_seen) => DateTime.t(),
          optional(:last_seen) => DateTime.t(),
          optional(:expires_at) => DateTime.t(),
          optional(:partial) => boolean(),
          optional(:revoked) => boolean(),
          optional(:tags) => [Normalise.tag()],
          optional(:sample) => String.t(),
          optional(:stix_id) => String.t() | nil
        }
  @type counts :: %{
          new: non_neg_integer(),
          updated: non_neg_integer(),
          unchanged: non_neg_integer(),
          rejected: non_neg_integer(),
          without_stix_id: non_neg_integer(),
          skipped: non_neg_integer(),
          rejections: %{String.t() => pos_integer()},
          by_type: %{String.t() => %{String.t() => pos_integer()}}
        }

  @typedoc """
  What `ingest/3` reads besides entries: the source's cursor, saved with the entries before it; the
  STIX object that the entries after it come from; one kept for later, with the reason it was
  skipped; and a record that could not be read, with its STIX type if it has one.
  """
  @type item ::
          entry()
          | {:cursor, map()}
          | {:mapped, object :: map()}
          | {:skipped, reason :: String.t(), object :: map()}
          | {:rejected, reason :: String.t(), stix_type :: String.t() | nil}

  @doc """
  Stores what a source reports and scores the observables again.

  Items are read lazily and stored in batches, each in its own transaction. A cursor ends its
  batch, so it is saved only with everything before it. If the source has moved to another feed
  since it was read, the cursor is not saved and the reading stops after that batch. An entry
  counts as `unchanged` when the source only confirms what it said before. `rejections` counts the
  rejected records by their reason, and `by_type` the skipped and rejected STIX objects by their
  type. The reasons read after "N records", and hold no values.
  """
  @spec ingest(Source.t(), Enumerable.t(item()), DateTime.t()) :: counts()
  def ingest(%Source{} = source, items, %DateTime{} = now) do
    counts = %{
      new: 0,
      updated: 0,
      unchanged: 0,
      rejected: 0,
      without_stix_id: 0,
      skipped: 0,
      rejections: %{},
      by_type: %{}
    }

    items
    |> chunk_samples()
    |> Enum.reduce_while(counts, fn batch, counts ->
      {feed, batch_counts} = ingest_batch(source, batch, now)
      counts = Map.merge(counts, batch_counts, &add/3)
      if feed == :same, do: {:cont, counts}, else: {:halt, counts}
    end)
  end

  @doc """
  Ends the reports of a source that no fetch has repeated since `since`, and returns how many. Without
  a `since` there is nothing to compare with.
  """
  @spec expire_left(Source.t(), since :: DateTime.t() | nil, DateTime.t()) :: non_neg_integer()
  def expire_left(%Source{}, nil, _now), do: 0

  def expire_left(%Source{id: source_id} = source, since, now) do
    {:ok, count} =
      scoring(fn ->
        left =
          from r in SourceReport,
            where: r.source_id == ^source_id and r.updated_at < ^since and r.expires_at > ^now,
            limit: @batch_size,
            select: r.id

        {count, ids} =
          Repo.update_all(
            from(r in SourceReport, where: r.id in subquery(left), select: r.observable_id),
            set: [expires_at: now, left_at: now]
          )

        score(ids, now)
        {:ok, count}
      end)

    if count == 0, do: 0, else: count + expire_left(source, since, now)
  end

  @doc "Whether some of the rejected records could be read, and only their value was not wanted."
  @spec any_readable?(rejections :: %{String.t() => pos_integer()}) :: boolean()
  def any_readable?(rejections),
    do: Enum.any?([@host_bits, @not_public, @too_large], &is_map_key(rejections, &1))

  defp add(:rejections, a, b), do: sum(a, b)
  defp add(:by_type, a, b), do: Map.merge(a, b, fn _type, a, b -> sum(a, b) end)
  defp add(_count, a, b), do: a + b

  defp sum(a, b), do: Map.merge(a, b, fn _key, a, b -> a + b end)

  # Batches of about @batch_size items, which end at a cursor. One goes on for a sample's last hashes:
  # after the first, there are at most three.
  defp chunk_samples(items) do
    Stream.chunk_while(
      items,
      {0, []},
      fn
        {:cursor, _cursor} = cursor, {_count, batch} ->
          {:cont, Enum.reverse([cursor | batch]), {0, []}}

        item, {count, batch} ->
          if count >= @batch_size + 3 or
               (count >= @batch_size and
                  (sample(item) == nil or sample(item) != sample(hd(batch)))),
             do: {:cont, Enum.reverse(batch), {1, [item]}},
             else: {:cont, {count + 1, [item | batch]}}
      end,
      fn
        {0, []} -> {:cont, {0, []}}
        {_count, batch} -> {:cont, Enum.reverse(batch), {0, []}}
      end
    )
  end

  @doc "Nil when there is none, also for an id that is not a number."
  @spec get_observable(String.t()) :: Observable.t() | nil
  def get_observable(id) do
    case Ecto.Type.cast(:id, id) do
      {:ok, id} when id <= @max_id -> Repo.get(Observable, id)
      _other -> nil
    end
  end

  @doc "The other known hashes of the same file."
  @spec siblings(Observable.t()) :: [Observable.t()]
  def siblings(%Observable{id: id}) do
    Repo.all(
      from o in Observable,
        join: l in "observable_links",
        on: l.linked_id == o.id,
        where: l.observable_id == ^id,
        order_by: o.type
    )
  end

  @doc "What the source sent: the record of the report, or the latest version of its STIX object."
  @spec record(SourceReport.t()) :: map() | nil
  def record(%SourceReport{id: id}) do
    Repo.one(
      from r in SourceReport,
        left_join: o in SourceObject,
        on: o.source_id == r.source_id and o.stix_id == fragment("?->>'id'", r.raw),
        where: r.id == ^id,
        select: type(coalesce(o.raw, r.raw), :map)
    )
  end

  @doc """
  Scores observables as of `now`, and says why.

  The stored score is from the last time a source reported the value, and reports have aged since.
  The observables come back in the same order, with their reports, live ones first, then the most
  confident, and with `false_positive`. The reports leave out `raw`.
  """
  @spec assess([Observable.t()], DateTime.t()) :: [{Observable.t(), [Score.reason()]}]
  def assess(observables, now) do
    # Not the whole source, which has its password.
    sources =
      from s in Source,
        select: struct(s, [:id, :name, :provider, :connector, :config, :withdrawn_at])

    reports =
      from r in SourceReport,
        join: s in assoc(r, :source),
        select: struct(r, ^(SourceReport.__schema__(:fields) -- [:raw])),
        select_merge: %{expires_at: counts_until(r, s)},
        order_by: [desc: r.confidence, asc: r.source_id],
        preload: [source: ^sources]

    groups = groups(Enum.map(observables, & &1.id))
    ids = Map.keys(groups)

    reports =
      Repo.all(from r in reports, where: r.observable_id in ^ids)
      |> Enum.group_by(& &1.observable_id)

    false_positives = false_positives(Enum.map(observables, & &1.id))

    for observable <- observables do
      observable = %{
        observable
        | source_reports: group_reports(groups[observable.id], reports, now, & &1.source_id),
          false_positive: false_positives[observable.id]
      }

      {score, verdict, reasons} =
        observable.source_reports
        |> Enum.map(
          &%{
            source: &1.source.name,
            provider: &1.source.provider,
            confidence: &1.confidence,
            last_seen: &1.last_seen,
            expires_at: &1.expires_at
          }
        )
        |> Score.compute(now)

      tlp = marking(observable, observable.source_reports, now)
      {%{observable | score: score, verdict: verdict, tlp: tlp}, reasons}
    end
  end

  defp false_positives(ids) do
    Repo.all(
      from o in Observable,
        left_join: f in FalsePositive,
        on: f.observable_id == o.id,
        where: o.id in ^ids,
        where:
          not is_nil(f.id) or
            (o.type in [:ipv4_cidr, :ipv6_cidr] and
               fragment("? >>= ANY (ARRAY(?))", o.ip, subquery(FalsePositive.addresses()))),
        select: {o.id, not is_nil(f.id)}
    )
    |> Map.new(fn {id, marked?} -> {id, if(marked?, do: :marked, else: :contains)} end)
  end

  @doc "How many observables have not expired."
  @spec count_live(DateTime.t()) :: non_neg_integer()
  def count_live(now), do: now |> live() |> Repo.aggregate(:count)

  @doc "The `count` observables that sources reported last for the first time, scored as of `now`."
  @spec newest(DateTime.t(), pos_integer()) :: [Observable.t()]
  def newest(now, count) do
    assessed(from(o in live(now), order_by: [desc: o.id], limit: ^count), now)
  end

  @doc "Scored as of `now`, with their reports."
  @spec by_id([pos_integer()], DateTime.t()) :: %{pos_integer() => Observable.t()}
  def by_id([], _now), do: %{}

  def by_id(ids, now),
    do: from(o in Observable, where: o.id in ^ids) |> assessed(now) |> Map.new(&{&1.id, &1})

  defp assessed(query, now),
    do: for({observable, _reasons} <- query |> Repo.all() |> assess(now), do: observable)

  defp live(now), do: from(o in Observable, where: o.expires_at > ^now)

  @doc "Counts the sources that reported the observable on each of the `count` days up to `today`."
  @spec reports_per_day(Observable.t(), Date.t(), pos_integer()) :: [
          {Date.t(), non_neg_integer()}
        ]
  def reports_per_day(%Observable{id: id}, today, count) do
    first = Date.add(today, 1 - count)

    counts =
      Repo.all(
        from d in "report_days",
          where: d.observable_id == ^id and d.day >= ^first,
          group_by: d.day,
          select: {d.day, count()}
      )
      |> Map.new()

    for day <- Date.range(first, today), do: {day, Map.get(counts, day, 0)}
  end

  @doc "The decision that the observable is harmless, with who took it, or nil."
  @spec get_false_positive(Scope.t(), Observable.t()) :: FalsePositive.t() | nil
  def get_false_positive(%Scope{}, %Observable{} = observable),
    do: observable |> false_positive() |> Repo.one() |> Repo.preload(:user)

  @doc "Takes the observable off every blocklist."
  @spec mark_false_positive(Scope.t(), Observable.t()) :: :ok
  def mark_false_positive(%Scope{user: user} = scope, %Observable{} = observable) do
    change_false_positive(
      scope,
      observable,
      "false_positive.mark",
      &Versions.remove_refused(&1, [observable]),
      fn ->
        Repo.insert_all(
          FalsePositive,
          [
            %{
              observable_id: observable.id,
              user_id: user.id,
              inserted_at: DateTime.utc_now()
            }
          ],
          on_conflict: :nothing
        )
      end
    )
  end

  @spec unmark_false_positive(Scope.t(), Observable.t()) :: :ok
  def unmark_false_positive(%Scope{} = scope, %Observable{} = observable) do
    change_false_positive(scope, observable, "false_positive.unmark", &Versions.enqueue/1, fn ->
      observable |> false_positive() |> Repo.delete_all()
    end)
  end

  defp false_positive(observable),
    do: from(f in FalsePositive, where: f.observable_id == ^observable.id)

  # A repeated click changes nothing, and is not recorded.
  defp change_false_positive(scope, observable, action, follow, change) do
    {:ok, :ok} =
      Versions.transact(fn ->
        with {1, _} <- change.() do
          Audit.log!(scope, action, observable.value)
          follow.(:false_positive)
        end

        {:ok, :ok}
      end)

    :ok
  end

  @doc "Scores every observable again, because reports lose weight as they age."
  @spec rescore(DateTime.t()) :: :ok
  def rescore(now) do
    observables =
      from o in Observable, where: o.expires_at > ^now or o.score > 0, select: %{id: o.id}

    rescore(observables, 0, now)
    Versions.enqueue(:rescoring)
  end

  @doc """
  Scores again every observable that the source reported, also those that count nothing, and computes
  the blocklists.
  """
  @spec rescore_source(integer(), DateTime.t()) :: :ok
  def rescore_source(source_id, now) do
    observables =
      from r in SourceReport, where: r.source_id == ^source_id, select: %{id: r.observable_id}

    rescore(observables, 0, now)
    Versions.compute_source({source_cause(source_id), source_id}, now)
  end

  defp source_cause(source_id) do
    withdrawn = from s in Source, where: s.id == ^source_id and not is_nil(s.withdrawn_at)
    if Repo.exists?(withdrawn), do: :withdrawal, else: :restoring
  end

  @doc """
  Why scores may have changed that no blocklist was computed with. A job that failed for good may have
  changed some too, and counts until Oban deletes it, a day later.
  """
  @spec rescoring() :: [Cause.t()]
  def rescoring do
    jobs =
      from j in Oban.Job,
        where: j.worker in ^Enum.map([RescoreWorker, RescoreSourceWorker], &inspect/1),
        where: j.state not in ["completed", "cancelled"],
        select: j.args

    for args <- Repo.all(jobs), uniq: true do
      case args do
        %{"source_id" => source_id} -> source_cause(source_id)
        %{} -> :rescoring
      end
    end
  end

  defp rescore(observables, last_id, now) do
    {:ok, ids} =
      scoring(fn ->
        ids =
          Repo.all(
            from o in subquery(observables),
              where: o.id > ^last_id,
              order_by: o.id,
              limit: @batch_size,
              select: o.id
          )

        score(ids, now)
        {:ok, ids}
      end)

    if ids == [], do: :ok, else: rescore(observables, List.last(ids), now)
  end

  # Scoring a hash also writes its siblings, which another batch may hold: two transactions that
  # score would deadlock, so they take turns. Oban's locks have one key, and never meet this one.
  defp scoring(work) do
    Repo.transact(
      fn ->
        Repo.put_time_limit("statement_timeout", @scoring_timeout)
        Repo.query!("SELECT pg_advisory_xact_lock(1, 1)")
        work.()
      end,
      timeout: @scoring_timeout
    )
  end

  defp sample(%{} = entry), do: Map.get(entry, :sample)
  defp sample(_item), do: nil

  defp ingest_batch(source, batch, now) do
    {entries, others} = Enum.split_with(batch, &is_map/1)
    checked = Enum.map(entries, &validate(source, &1))
    valid = for {:ok, entry} <- checked, do: entry

    unique =
      valid
      |> Enum.reduce(
        %{},
        &Map.update(&2, {&1.type, &1.value}, &1, fn kept -> stronger(kept, &1) end)
      )
      |> Map.to_list()

    skipped = for {:skipped, reason, object} <- others, do: {reason, object}
    mapped = for {:mapped, object} <- others, do: {nil, object}

    rejected =
      for({:rejected, reason, type} <- others, do: {reason, type}) ++
        for {:error, reason} <- checked, do: {reason, nil}

    {:ok, {changes, feeds}} =
      scoring(fn ->
        changes = store(source, unique, now)
        keep(source, mapped ++ skipped, now)
        {:ok, {changes, for({:cursor, cursor} <- others, do: save_cursor(source, cursor))}}
      end)

    {if(:moved in feeds, do: :moved, else: :same),
     Map.merge(
       %{
         new: 0,
         updated: 0,
         unchanged: 0,
         rejected: length(rejected),
         without_stix_id: Enum.count(valid, &is_nil(&1.stix_id)),
         skipped: length(skipped),
         rejections: rejected |> Enum.map(&elem(&1, 0)) |> Enum.frequencies(),
         by_type: by_type(skipped, rejected)
       },
       Enum.frequencies(changes)
     )}
  end

  defp save_cursor(source, cursor) do
    query = from s in Source, where: s.id == ^source.id and s.feed_version == ^source.feed_version

    case Repo.update_all(query, set: [cursor: cursor]) do
      {1, _rows} -> :same
      {0, _rows} -> :moved
    end
  end

  defp by_type(skipped, rejected) do
    (for({_reason, %{"type" => type}} <- skipped, do: {type, "skipped"}) ++
       for({_reason, type} <- rejected, type != nil, do: {type, "rejected"}))
    |> Enum.frequencies()
    |> Enum.reduce(%{}, fn {{type, kind}, count}, by_type ->
      Map.update(by_type, type, %{kind => count}, &Map.put(&1, kind, count))
    end)
  end

  # The latest version received replaces the others. Two copies of one object in a batch would
  # make the insert fail, so the last one is kept.
  defp keep(_source, [], _now), do: :ok

  defp keep(source, objects, now) do
    rows =
      for {reason, %{"id" => id, "type" => type} = object} <- objects,
          into: %{},
          do:
            {id,
             %{
               source_id: source.id,
               stix_id: id,
               type: type,
               reason: reason,
               raw: object,
               inserted_at: now,
               updated_at: now
             }}

    Repo.insert_all(SourceObject, Map.values(rows),
      on_conflict: {:replace, [:type, :reason, :raw, :updated_at]},
      conflict_target: [:source_id, :stix_id]
    )

    :ok
  end

  # PostgreSQL stores no broken UTF-8 and no NUL character, and one entry must not stop the feed.
  defp validate(source, %{type: type, value: value} = entry) do
    with true <- String.valid?(value),
         {:ok, type, value, tags} <- Normalise.normalise(type, value),
         [] <- tags -- source.accepted_tags,
         :ok <- Normalise.check_size(type, value, source.min_ipv4_prefix),
         :ok <- Storable.check(entry) do
      {:ok,
       Map.merge(entry, %{type: type, value: value, tags: tags, stix_id: Stix.id(type, value)})}
    else
      [:host_bits] -> {:error, @host_bits}
      [_ | _] -> {:error, @not_public}
      {:error, :too_large} -> {:error, @too_large}
      {:error, reason} when is_binary(reason) -> {:error, reason}
      _invalid -> {:error, "whose value is not valid"}
    end
  end

  # A source has one report for each value, and two of its objects may name the same one. In one
  # batch, a live entry beats a revoked one, then a whole entry a partial one; between equals, the
  # last one read wins.
  defp stronger(kept, entry), do: if(strength(entry) >= strength(kept), do: entry, else: kept)

  defp strength(entry),
    do: {not Map.get(entry, :revoked, false), not Map.get(entry, :partial, false)}

  # Against the stored report, only the object that wrote it can revoke it, or make a live, whole
  # report partial. Otherwise the report stays.
  defp replaces?(nil, _entry, _now), do: true

  defp replaces?(%SourceReport{} = previous, entry, now) do
    cond do
      entry.raw["id"] != nil and entry.raw["id"] == previous.raw["id"] ->
        true

      Map.get(entry, :revoked, false) ->
        false

      Map.get(entry, :partial, false) ->
        previous.partial or not DateTime.after?(previous.expires_at, now)

      true ->
        true
    end
  end

  defp store(_source, [], _now), do: []

  defp store(source, entries, now) do
    ids = lock_observables(source, entries, now)

    previous =
      Repo.all(
        from r in SourceReport,
          where: r.source_id == ^source.id and r.observable_id in ^Map.values(ids)
      )
      |> Map.new(&{&1.observable_id, &1})

    {entries, kept} =
      Enum.split_with(entries, fn {key, entry} ->
        replaces?(previous[Map.fetch!(ids, key)], entry, now)
      end)

    reports =
      for {key, entry} <- entries do
        id = Map.fetch!(ids, key)
        {previous[id], report(source, entry, id, previous[id], now)}
      end

    rows = Enum.map(reports, &elem(&1, 1))

    Repo.insert_all(SourceReport, rows,
      on_conflict: {:replace_all_except, [:id, :inserted_at]},
      conflict_target: [:observable_id, :source_id]
    )

    days =
      for {key, entry} <- entries do
        day = entry |> seen_at(now) |> DateTime.to_date()
        %{observable_id: Map.fetch!(ids, key), source_id: source.id, day: day}
      end

    Repo.insert_all("report_days", days, on_conflict: :nothing)
    link_samples(entries, ids)

    score(Map.values(ids), now)
    Enum.map(reports, &change/1) ++ Enum.map(kept, fn _entry -> :unchanged end)
  end

  # A file has one hash of each type. A sample with more is several files, and is not linked. Nor is
  # a hash that is already linked to another file's: the first file stored keeps it.
  defp link_samples(entries, ids) do
    files =
      for {sample, keys} <- Enum.group_by(entries, &elem(&1, 1)[:sample], &elem(&1, 0)),
          sample != nil,
          file = Map.new(keys, fn {type, _value} = key -> {type, Map.fetch!(ids, key)} end),
          map_size(file) == length(keys),
          do: file

    siblings =
      from(l in "observable_links",
        join: o in Observable,
        on: o.id == l.linked_id,
        where: l.observable_id in ^Enum.flat_map(files, &Map.values/1),
        select: {l.observable_id, {o.type, o.id}}
      )
      |> Repo.all()
      |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))

    links =
      for file <- files,
          free = Enum.reject(Map.values(file), &other_file?(siblings[&1], file)),
          a <- free,
          b <- free,
          a != b,
          do: %{observable_id: a, linked_id: b}

    Repo.insert_all("observable_links", links, on_conflict: :nothing)
  end

  defp other_file?(nil, _file), do: false

  defp other_file?(siblings, file),
    do: Enum.any?(siblings, fn {type, id} -> Map.get(file, type, id) != id end)

  # Each observable with its siblings, itself first.
  defp groups(ids) do
    linked =
      Repo.all(
        from l in "observable_links",
          where: l.observable_id in ^ids,
          select: {l.observable_id, l.linked_id}
      )
      |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))

    for id <- ids, group = [id | Map.get(linked, id, [])], member <- group, into: %{} do
      {member, [member | List.delete(group, member)]}
    end
  end

  # One report for each source, live before expired, then the most confident: siblings often come from
  # the same one.
  defp group_reports(group, reports, now, source) do
    group
    |> Enum.flat_map(&Map.get(reports, &1, []))
    |> Enum.sort_by(&{DateTime.after?(&1.expires_at, now), &1.confidence}, :desc)
    |> Enum.uniq_by(source)
  end

  # Touching existing rows locks them, and returns their ids along with the new ones.
  defp lock_observables(source, entries, now) do
    rows =
      for {{type, value}, entry} <- entries do
        %{type: type, value: value, ip: ip(type, value), tags: entry.tags, stix_id: entry.stix_id}
        |> Map.merge(%{tlp: tlp(source, entry), inserted_at: now, updated_at: now})
      end

    {_count, observables} =
      Repo.insert_all(Observable, rows,
        on_conflict: {:replace, [:updated_at]},
        conflict_target: [:type, :value],
        returning: [:id, :type, :value]
      )

    Map.new(observables, &{{&1.type, &1.value}, &1.id})
  end

  @doc "The address or network of a normalised value, and nil for the other types."
  @spec ip(Normalise.type(), String.t()) :: Postgrex.INET.t() | nil
  def ip(type, value) when type in [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr],
    do: Ecto.Type.cast!(Inet, value)

  def ip(_type, _value), do: nil

  defp report(source, entry, observable_id, previous, now) do
    seen_at = seen_at(entry, now)
    last_seen = latest([seen_at | seen(previous, :last_seen)])

    %{
      observable_id: observable_id,
      source_id: source.id,
      confidence: Map.get(entry, :confidence, source.confidence),
      tlp: tlp(source, entry),
      labels: Map.get(entry, :labels, []),
      description: entry |> Map.get(:description) |> shorten(),
      raw: entry.raw,
      partial: Map.get(entry, :partial, false),
      first_seen:
        Enum.min(
          [Map.get(entry, :first_seen, seen_at), now | seen(previous, :first_seen)],
          DateTime
        ),
      last_seen: last_seen,
      expires_at: expires_at(source, entry, last_seen, now),
      inserted_at: now,
      updated_at: now
    }
  end

  defp tlp(source, entry), do: Map.get(entry, :tlp, source.tlp)

  defp shorten(nil), do: nil
  defp shorten(text), do: String.slice(text, 0, @max_description)

  defp seen(nil, _field), do: []
  defp seen(%SourceReport{} = report, field), do: [Map.fetch!(report, field)]

  defp latest(times), do: Enum.max(times, DateTime)

  defp ttl_days(%Source{ttl_days: days}, _type) when is_integer(days), do: days
  defp ttl_days(_source, type) when type in [:md5, :sha1, :sha256, :sha512], do: 365
  defp ttl_days(_source, type) when type in [:domain, :url, :email], do: 90
  defp ttl_days(_source, _ip), do: 30

  # A source's dates are never later than the fetch.
  defp seen_at(entry, now), do: Enum.min([Map.get(entry, :last_seen, now), now], DateTime)

  # A revoked report takes the value out of blocklists at once.
  defp expires_at(_source, %{revoked: true}, _last_seen, now), do: now

  defp expires_at(source, entry, last_seen, _now) do
    Map.get_lazy(entry, :expires_at, fn ->
      DateTime.add(last_seen, ttl_days(source, entry.type) * @day_seconds)
    end)
  end

  defp change({nil, _report}), do: :new

  defp change({%SourceReport{} = previous, report}) do
    said = [:confidence, :tlp, :labels, :description, :raw]
    if Map.take(previous, said) == Map.take(report, said), do: :unchanged, else: :updated
  end

  # Siblings are scored together, so scoring one scores its siblings too.
  defp score(observable_ids, now) do
    groups = groups(observable_ids)
    ids = groups |> Map.keys() |> Enum.sort()

    reports =
      from(r in SourceReport,
        where: r.observable_id in ^ids,
        join: s in assoc(r, :source),
        select:
          {r.observable_id,
           %{
             confidence: r.confidence,
             tlp: r.tlp,
             first_seen: r.first_seen,
             last_seen: r.last_seen,
             expires_at: counts_until(r, s),
             source: s.name,
             provider: s.provider
           }}
      )
      |> Repo.all()
      |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))

    rows =
      for observable <- Repo.all(from o in Observable, where: o.id in ^ids, order_by: o.id),
          group_reports = group_reports(groups[observable.id], reports, now, & &1.source),
          group_reports != [],
          do: scored(observable, group_reports, now)

    Repo.insert_all(Observable, rows,
      on_conflict:
        {:replace, [:score, :verdict, :tlp, :first_seen, :last_seen, :expires_at, :updated_at]},
      conflict_target: :id
    )
  end

  # The strictest of the live reports. When all have expired, the last one stays.
  defp marking(observable, reports, now) do
    case Enum.filter(reports, &DateTime.after?(&1.expires_at, now)) do
      [] -> observable.tlp
      live -> live |> Enum.map(& &1.tlp) |> TLP.strictest()
    end
  end

  defp scored(%Observable{} = observable, reports, now) do
    {score, verdict, _reasons} = Score.compute(reports, now)

    %{
      id: observable.id,
      type: observable.type,
      value: observable.value,
      ip: observable.ip,
      score: score,
      verdict: verdict,
      tlp: marking(observable, reports, now),
      first_seen: reports |> Enum.map(& &1.first_seen) |> Enum.min(DateTime),
      last_seen: reports |> Enum.map(& &1.last_seen) |> latest(),
      expires_at: reports |> Enum.map(& &1.expires_at) |> latest(),
      inserted_at: observable.inserted_at,
      updated_at: now
    }
  end
end
