defmodule Busybody.IntelPropertiesTest do
  # Not async: like the Intel tests, runs store addresses that other tests store too.
  use Busybody.DataCase, async: false
  use ExUnitProperties

  import Busybody.Generators
  import Busybody.SourcesFixtures

  alias Busybody.Intel
  alias Busybody.Intel.{Normalise, Observable, Score, SourceReport}

  @moduletag :property_db

  @now ~U[2026-12-20 12:00:00.000000Z]

  defp entry(type, value, attrs \\ %{}),
    do: Map.merge(%{type: type, value: value, raw: %{}}, attrs)

  describe "CIDR bounds" do
    property "a source takes networks of its bound or smaller, and counts the others as rejected" do
      check all bound <- integer(12..32),
                networks <-
                  list_of(one_of([observable(:ipv4_cidr), observable(:ipv6_cidr)]),
                    max_length: 30
                  ),
                max_runs: runs(:db) do
        rolled_back(fn ->
          source = source_fixture(%{min_ipv4_prefix: bound, accepted_tags: Normalise.tags()})
          entries = Enum.map(networks, fn {type, raw} -> entry(type, raw) end)

          # A network written with host bits may be one host with its netmask.
          refused =
            Enum.count(networks, fn {type, raw} ->
              {:ok, type, value, tags} = Normalise.normalise(type, raw)
              :host_bits in tags or prefix(value) < if(type == :ipv4_cidr, do: bound, else: 32)
            end)

          assert %{rejected: ^refused} = Intel.ingest(source, entries, @now)

          for %{type: type, value: value} <- Repo.all(Observable) do
            assert prefix(value) >= if(type == :ipv4_cidr, do: bound, else: 32)
          end
        end)
      end
    end

    property "no source can take IPv4 networks larger than /12" do
      check all bound <- integer(0..11), max_runs: runs(:db) do
        rolled_back(fn ->
          assert_raise Ecto.ConstraintError, fn -> source_fixture(%{min_ipv4_prefix: bound}) end
        end)
      end
    end
  end

  # Found by "no source can take IPv4 networks larger than /12".
  test "a source cannot be set to take a /11" do
    assert_raise Ecto.ConstraintError, fn -> source_fixture(%{min_ipv4_prefix: 11}) end
  end

  property "a value that stix refuses is stored as it is, without an identifier, and counted" do
    check all raws <- list_of(url(url_host(), ~c"|^`{}\\\"<>"), max_length: 20),
              max_runs: runs(:db) do
      rolled_back(fn ->
        source = source_fixture(%{accepted_tags: Normalise.tags()})
        counts = Intel.ingest(source, Enum.map(raws, &entry(:url, &1)), @now)

        refused =
          Enum.count(raws, fn raw ->
            {:ok, :url, value, _tags} = Normalise.normalise(:url, raw)
            Busybody.Stix.id(:url, value) == nil
          end)

        assert counts.without_stix_id == refused

        for raw <- raws do
          {:ok, :url, value, _tags} = Normalise.normalise(:url, raw)
          assert %{stix_id: stix_id} = Repo.get_by!(Observable, type: :url, value: value)
          assert stix_id == Busybody.Stix.id(:url, value)
        end
      end)
    end
  end

  describe "hash siblings" do
    property "are linked by sample, in any order, across sources and batches, and only by sample" do
      check all samples <- uniq_list_of(hash_sample(), min_length: 1, max_length: 4),
                known <- list_of(algorithms(), length: length(samples)),
                copies <- list_of(integer(1..2), length: length(samples)),
                records <- shuffle(records(samples, known, copies)),
                splits <- list_of(integer(0..2), length: length(records)),
                max_runs: runs(:db) do
        rolled_back(fn ->
          sources = for _ <- 0..2, do: source_fixture(%{confidence: 80})

          ingest = fn ->
            records
            |> Enum.zip(splits)
            |> Enum.chunk_by(&elem(&1, 1))
            |> Enum.each(fn [{_, split} | _] = batch ->
              entries = Enum.flat_map(batch, &elem(&1, 0))
              Intel.ingest(Enum.at(sources, split), entries, @now)
            end)
          end

          ingest.()
          groups = groups()
          scores = scores()

          for {sample, algos} <- Enum.zip(samples, known) do
            hashes = for algo <- algos, do: sample[algo]
            ids = for hash <- hashes, do: Repo.get_by!(Observable, value: hash).id

            for id <- ids, do: assert(groups[id] == MapSet.new(ids))

            assessed = ids |> Enum.map(&Repo.get!(Observable, &1)) |> Intel.assess(@now)
            assert assessed |> Enum.map(&verdict/1) |> Enum.uniq() |> length() == 1
          end

          ingest.()
          assert groups() == groups
          assert scores() == scores
        end)
      end
    end
  end

  property "the nightly rescore stores what the scoring function gives, and changes nothing the second time" do
    check all reports <-
                list_of(
                  tuple({ipv4_tuple(:public), integer(0..3), integer(0..100), integer(0..60)}),
                  min_length: 1,
                  max_length: 20
                ),
              days <- integer(0..60),
              max_runs: runs(:db) do
      rolled_back(fn ->
        sources =
          for n <- 0..3, do: source_fixture(%{confidence: 80, provider: "provider-#{rem(n, 2)}"})

        for {ip, source, confidence, days_ago} <- reports do
          value = ip |> :inet.ntoa() |> List.to_string()
          seen = DateTime.add(@now, -days_ago, :day)
          entry = entry(:ipv4, value, %{confidence: confidence, last_seen: seen})
          Intel.ingest(Enum.at(sources, source), [entry], @now)
        end

        later = DateTime.add(@now, days, :day)
        assert Intel.rescore(later) == :ok
        stored = Repo.all(from o in Observable, order_by: o.id)

        for observable <- stored do
          {score, verdict, _reasons} = observable |> stored_reports() |> Score.compute(later)
          assert {observable.score, observable.verdict} == {score, verdict}
        end

        assert Intel.rescore(later) == :ok
        assert Repo.all(from o in Observable, order_by: o.id) == stored
      end)
    end
  end

  defp prefix(value), do: value |> String.split("/") |> List.last() |> String.to_integer()

  defp algorithms do
    gen all count <- integer(2..4), algos <- shuffle([:md5, :sha1, :sha256, :sha512]) do
      Enum.take(algos, count)
    end
  end

  # A record carries the hashes its source knows of the sample, which follow each other.
  defp records(samples, known, copies) do
    for {{sample, algos}, count} <- Enum.zip(Enum.zip(samples, known), copies), _ <- 1..count do
      for algo <- algos, do: entry(algo, sample[algo], %{sample: sample.sha256})
    end
  end

  defp groups do
    links = Repo.all(from l in "observable_links", select: {l.observable_id, l.linked_id})

    for id <- Repo.all(from o in Observable, select: o.id), into: %{} do
      {id, MapSet.new([id | for({^id, linked} <- links, do: linked)])}
    end
  end

  defp scores,
    do: Repo.all(from o in Observable, order_by: o.id, select: {o.id, o.score, o.verdict})

  defp verdict({observable, _reasons}), do: {observable.score, observable.verdict}

  defp stored_reports(observable) do
    Repo.all(
      from r in SourceReport,
        join: s in assoc(r, :source),
        where: r.observable_id == ^observable.id,
        select: %{
          source: s.name,
          provider: s.provider,
          confidence: r.confidence,
          last_seen: r.last_seen,
          expires_at: r.expires_at
        }
    )
  end
end
