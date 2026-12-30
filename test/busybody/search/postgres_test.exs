defmodule Busybody.Search.PostgresTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use Busybody.DataCase, async: false

  import Busybody.SourcesFixtures

  alias Busybody.{Extractor, Intel, Search}

  @now ~U[2026-12-20 12:00:00.000000Z]

  defp ingest(source, entries, now \\ @now) do
    Intel.ingest(
      source,
      for({type, value} <- entries, do: %{type: type, value: value, raw: %{}}),
      now
    )
  end

  defp lookup(text, now \\ @now) do
    %{known: known, missing: missing} = text |> Extractor.extract() |> Search.lookup(now)

    {Enum.map(known, &{&1.observable.value, &1.relation, &1.known_ips}),
     Enum.map(missing, &{&1.match.value, &1.known_ips})}
  end

  test "finds exact values in the order they were asked for, and lists the rest as missing" do
    ingest(source_fixture(), ipv4: "8.8.8.8", domain: "evil.com")

    assert lookup("evil[.]com 8.8.8.8 other.com") ==
             {[{"evil.com", :exact, 0}, {"8.8.8.8", :exact, 0}], [{"other.com", 0}]}
  end

  test "an address inside a known network is known through the network" do
    ingest(source_fixture(), ipv4_cidr: "1.10.16.0/20", ipv6_cidr: "2a00:1::/32")

    assert lookup("1.10.16.5 2a00:1::7 1.10.32.1") ==
             {[
                {"1.10.16.0/20", {:contains, "1.10.16.5"}, 0},
                {"2a00:1::/32", {:contains, "2a00:1::7"}, 0}
              ], [{"1.10.32.1", 0}]}
  end

  test "a value known only through networks comes with the one with the highest score" do
    ingest(source_fixture(%{confidence: 40}), ipv4_cidr: "8.8.0.0/16")
    ingest(source_fixture(%{confidence: 90}), ipv4_cidr: "8.8.8.0/24", ipv4: "8.8.8.8")

    covered = fn text ->
      %{covered: covered} = text |> Extractor.extract() |> Search.lookup(@now)
      Enum.map(covered, &{&1.match.value, &1.network.value})
    end

    assert covered.("8.8.8.9 8.8.8.8 8.8.9.0/24 9.9.9.9") ==
             [{"8.8.8.9", "8.8.8.0/24"}, {"8.8.9.0/24", "8.8.0.0/16"}]
  end

  test "a searched network finds the known addresses inside it" do
    ingest(source_fixture(), ipv4: "8.8.8.8", ipv4: "8.8.4.4", ipv4: "9.9.9.9")

    assert lookup("8.8.0.0/16") ==
             {[
                {"8.8.4.4", {:inside, "8.8.0.0/16"}, 0},
                {"8.8.8.8", {:inside, "8.8.0.0/16"}, 0}
              ], [{"8.8.0.0/16", 2}]}
  end

  test "a known network counts the addresses inside it, and is listed once" do
    ingest(source_fixture(), ipv4: "8.8.8.8", ipv4_cidr: "8.8.0.0/16")

    assert lookup("8.8.0.0/16 8.8.8.8") ==
             {[{"8.8.0.0/16", :exact, 1}, {"8.8.8.8", :exact, 0}], []}
  end

  test "returns at most 100 addresses of a network, but counts them all" do
    ingest(source_fixture(), for(n <- 1..120, do: {:ipv4, "8.8.8.#{n}"}))

    assert {known, [{"8.8.8.0/24", 120}]} = lookup("8.8.8.0/24")
    assert length(known) == 100
  end

  test "looks up thousands of networks among many addresses in time" do
    Repo.query!("""
    INSERT INTO observables (type, value, ip, score, verdict, first_seen, last_seen, expires_at, inserted_at, updated_at)
    SELECT 'ipv4', host(ip), ip, n % 101, 'unknown', now(), now(), now(), now(), now()
    FROM (SELECT n, '20.0.0.0'::inet + n::bigint * 199 AS ip FROM generate_series(1, 50000) n) a
    """)

    Repo.query!("ANALYZE observables")
    # What a connection does after a few searches.
    Repo.query!("SET LOCAL plan_cache_mode = force_generic_plan")

    for count <- [500, 8_000] do
      networks = for n <- 1..count, do: "20.#{div(n, 256)}.#{rem(n, 256)}.0/24"
      matches = networks |> Enum.join(" ") |> Extractor.extract()
      {time, %{known: known}} = :timer.tc(fn -> Search.lookup(matches, @now) end, :millisecond)
      assert length(known) == 100
      assert time < 3_000
    end
  end

  test "scores as of now, not as of the last report" do
    ingest(source_fixture(%{confidence: 80}), ipv4: "8.8.8.8")
    [match] = Extractor.extract("8.8.8.8")

    score = fn days ->
      %{known: [%{observable: observable}]} =
        Search.lookup([match], DateTime.add(@now, days, :day))

      {observable.score, observable.verdict}
    end

    assert score.(0) == {80, :malicious}
    assert score.(15) == {60, :suspicious}
    assert score.(31) == {0, :unknown}
  end

  test "keeps the order and the verdicts of a long list, but not its reports" do
    values = for n <- 1..1_001, do: "v#{n}.example.com"
    ingest(source_fixture(%{confidence: 80}), for(value <- values, do: {:domain, value}))

    %{known: known} = values |> Enum.join("\n") |> Extractor.extract() |> Search.lookup(@now)

    assert Enum.map(known, &{&1.observable.value, &1.observable.verdict}) ==
             Enum.map(values, &{&1, :malicious})

    refute Enum.any?(known, &Ecto.assoc_loaded?(&1.observable.source_reports))
  end

  test "nothing to look up" do
    assert lookup("hello") == {[], []}
  end
end
