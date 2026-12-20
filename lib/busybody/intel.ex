defmodule Busybody.Intel do
  @moduledoc "Observables, and what the sources report about them."

  import Ecto.Query

  alias Busybody.Intel.{Indicator, Inet, Observable, Score, SourceReport, TLP}
  alias Busybody.Repo
  alias Busybody.Sources.Source

  @batch_size 1_000
  @day_seconds 86_400

  @typedoc "One entry of a feed. What it leaves out comes from the source."
  @type entry :: %{
          :type => Indicator.type(),
          :value => String.t(),
          :raw => map(),
          optional(:confidence) => 0..100,
          optional(:tlp) => TLP.t(),
          optional(:labels) => [String.t()],
          optional(:description) => String.t(),
          optional(:first_seen) => DateTime.t(),
          optional(:last_seen) => DateTime.t()
        }
  @type counts :: %{
          new: non_neg_integer(),
          updated: non_neg_integer(),
          unchanged: non_neg_integer(),
          rejected: non_neg_integer()
        }

  @doc """
  Stores what a source reports and scores the observables again.

  Entries are read lazily and stored in batches, each in its own transaction. An entry counts as
  `unchanged` when the source only confirms what it said before.
  """
  @spec ingest(Source.t(), Enumerable.t(entry()), DateTime.t()) :: counts()
  def ingest(%Source{} = source, entries, %DateTime{} = now) do
    entries
    |> Stream.chunk_every(@batch_size)
    |> Enum.reduce(%{new: 0, updated: 0, unchanged: 0, rejected: 0}, fn batch, counts ->
      Map.merge(counts, ingest_batch(source, batch, now), fn _key, a, b -> a + b end)
    end)
  end

  @doc "Raises `Ecto.NoResultsError` when there is none."
  @spec get_observable!(String.t()) :: Observable.t()
  def get_observable!(id), do: Repo.get!(Observable, id)

  @doc """
  Scores observables as of `now`, and says why.

  The stored score is from the last time a source reported the value, and reports have aged since.
  The observables come back in the same order, with their reports, the most confident first. The
  reports leave out `raw`.
  """
  @spec assess([Observable.t()], DateTime.t()) :: [{Observable.t(), [Score.reason()]}]
  def assess(observables, now) do
    reports =
      from r in SourceReport,
        select: struct(r, ^(SourceReport.__schema__(:fields) -- [:raw])),
        order_by: [desc: r.confidence, asc: r.source_id],
        preload: :source

    for observable <- Repo.preload(observables, source_reports: reports) do
      {score, verdict, reasons} =
        observable.source_reports
        |> Enum.map(
          &%{
            source: &1.source.name,
            confidence: &1.confidence,
            last_seen: &1.last_seen,
            expires_at: &1.expires_at
          }
        )
        |> Score.compute(now)

      {%{observable | score: score, verdict: verdict}, reasons}
    end
  end

  @doc "Counts the sources that reported the observable on each of the `count` days up to `today`."
  @spec reports_per_day(Observable.t(), Date.t(), pos_integer()) :: [non_neg_integer()]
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

    for day <- Date.range(first, today), do: Map.get(counts, day, 0)
  end

  defp ingest_batch(source, batch, now) do
    valid = Enum.flat_map(batch, &validate/1)
    # The order keeps two sources that share values from deadlocking.
    entries = valid |> Map.new(&{{&1.type, &1.value}, &1}) |> Enum.sort()

    {:ok, changes} = Repo.transact(fn -> {:ok, store(source, entries, now)} end)

    Map.merge(
      %{new: 0, updated: 0, unchanged: 0, rejected: length(batch) - length(valid)},
      Enum.frequencies(changes)
    )
  end

  defp validate(%{type: type, value: value} = entry) do
    with {:ok, value} <- Indicator.normalise(type, value),
         :ok <- Indicator.check_public(type, value) do
      [%{entry | value: value}]
    else
      {:error, _reason} -> []
    end
  end

  defp store(_source, [], _now), do: []

  defp store(source, entries, now) do
    ids = lock_observables(entries, now)

    previous =
      Repo.all(
        from r in SourceReport,
          where: r.source_id == ^source.id and r.observable_id in ^Map.values(ids)
      )
      |> Map.new(&{&1.observable_id, &1})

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

    score(Map.values(ids), now)
    Enum.map(reports, &change/1)
  end

  # Touching existing rows locks them, and returns their ids along with the new ones.
  defp lock_observables(entries, now) do
    rows =
      for {{type, value}, _entry} <- entries,
          do: %{type: type, value: value, ip: ip(type, value), inserted_at: now, updated_at: now}

    {_count, observables} =
      Repo.insert_all(Observable, rows,
        on_conflict: {:replace, [:updated_at]},
        conflict_target: [:type, :value],
        returning: [:id, :type, :value]
      )

    Map.new(observables, &{{&1.type, &1.value}, &1.id})
  end

  defp ip(type, value) when type in [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr],
    do: Ecto.Type.cast!(Inet, value)

  defp ip(_type, _value), do: nil

  defp report(source, entry, observable_id, previous, now) do
    seen_at = seen_at(entry, now)
    last_seen = latest([seen_at | seen(previous, :last_seen)])

    %{
      observable_id: observable_id,
      source_id: source.id,
      confidence: Map.get(entry, :confidence, source.confidence),
      tlp: Map.get(entry, :tlp, source.tlp),
      labels: Map.get(entry, :labels, []),
      description: Map.get(entry, :description),
      raw: entry.raw,
      first_seen:
        Enum.min([Map.get(entry, :first_seen, seen_at) | seen(previous, :first_seen)], DateTime),
      last_seen: last_seen,
      expires_at: DateTime.add(last_seen, ttl_days(source, entry.type) * @day_seconds),
      inserted_at: now,
      updated_at: now
    }
  end

  defp seen(nil, _field), do: []
  defp seen(%SourceReport{} = report, field), do: [Map.fetch!(report, field)]

  defp latest(times), do: Enum.max(times, DateTime)

  defp ttl_days(%Source{ttl_days: days}, _type) when is_integer(days), do: days
  defp ttl_days(_source, type) when type in [:md5, :sha1, :sha256], do: 365
  defp ttl_days(_source, type) when type in [:domain, :url, :email], do: 90
  defp ttl_days(_source, _ip), do: 30

  defp seen_at(entry, now), do: Map.get(entry, :last_seen, now)

  defp change({nil, _report}), do: :new

  defp change({%SourceReport{} = previous, report}) do
    said = [:confidence, :tlp, :labels, :description, :raw]
    if Map.take(previous, said) == Map.take(report, said), do: :unchanged, else: :updated
  end

  defp score(observable_ids, now) do
    rows =
      from(o in Observable,
        where: o.id in ^observable_ids,
        join: r in assoc(o, :source_reports),
        join: s in assoc(r, :source),
        select: {o, map(r, [:confidence, :tlp, :first_seen, :last_seen, :expires_at]), s.name}
      )
      |> Repo.all()
      |> Enum.group_by(&elem(&1, 0), fn {_observable, report, source} ->
        Map.put(report, :source, source)
      end)
      |> Enum.map(fn {observable, reports} -> scored(observable, reports, now) end)

    Repo.insert_all(Observable, rows,
      on_conflict:
        {:replace, [:score, :verdict, :tlp, :first_seen, :last_seen, :expires_at, :updated_at]},
      conflict_target: :id
    )
  end

  defp scored(%Observable{} = observable, reports, now) do
    {score, verdict, _reasons} = Score.compute(reports, now)

    %{
      id: observable.id,
      type: observable.type,
      value: observable.value,
      score: score,
      verdict: verdict,
      tlp: reports |> Enum.map(& &1.tlp) |> TLP.strictest(),
      first_seen: reports |> Enum.map(& &1.first_seen) |> Enum.min(DateTime),
      last_seen: reports |> Enum.map(& &1.last_seen) |> latest(),
      expires_at: reports |> Enum.map(& &1.expires_at) |> latest(),
      inserted_at: observable.inserted_at,
      updated_at: now
    }
  end
end
