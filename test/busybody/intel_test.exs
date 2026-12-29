defmodule Busybody.IntelTest do
  use Busybody.DataCase, async: true

  import Busybody.SourcesFixtures

  alias Busybody.Intel
  alias Busybody.Intel.{Observable, SourceReport}
  alias Busybody.Sources.{Source, SourceObject}

  @now ~U[2026-12-20 12:00:00.000000Z]
  @md5 String.duplicate("af", 16)

  defp entry(type, value, attrs \\ %{}),
    do: Map.merge(%{type: type, value: value, raw: %{"v" => value}}, attrs)

  defp days(time, days), do: DateTime.add(time, days, :day)

  test "stores an entry with the source's defaults" do
    source = source_fixture(%{confidence: 75, tlp: :green})

    assert Intel.ingest(source, [entry(:domain, "EVIL.com")], @now) ==
             %{
               new: 1,
               updated: 0,
               unchanged: 0,
               rejected: 0,
               without_stix_id: 0,
               skipped: 0,
               rejections: %{},
               by_type: %{}
             }

    assert [observable] = Repo.all(Observable)
    expires_at = days(@now, 90)

    assert %{
             type: :domain,
             value: "evil.com",
             ip: nil,
             score: 75,
             verdict: :malicious,
             tlp: :green,
             first_seen: @now,
             last_seen: @now,
             expires_at: ^expires_at
           } = observable

    assert [%{confidence: 75, raw: %{"v" => "EVIL.com"}}] = Repo.all(SourceReport)
  end

  test "each kind of indicator has its own time to live, unless the source sets one" do
    entries = [entry(:ipv4, "8.8.8.8"), entry(:md5, String.duplicate("a", 32))]
    Intel.ingest(source_fixture(), entries, @now)

    assert Repo.all(from o in Observable, order_by: o.type, select: o.expires_at) ==
             [days(@now, 30), days(@now, 365)]

    Intel.ingest(source_fixture(%{ttl_days: 2}), [entry(:ipv4, "9.9.9.9")], @now)
    assert Repo.get_by!(Observable, value: "9.9.9.9").expires_at == days(@now, 2)
  end

  test "counts rejected values by reason, without the values" do
    entries = [
      entry(:ipv4, "8.8.8.8"),
      entry(:ipv4, "10.0.0.1"),
      entry(:ipv4_cidr, "10.1.2.3/20"),
      entry(:ipv4_cidr, "0.0.0.0/0"),
      entry(:ipv4_cidr, "45.1.2.3/20"),
      entry(:ipv4_cidr, "8.0.0.0/12"),
      entry(:ipv4, "nope"),
      entry(:url, "http://c.com/" <> <<255>>),
      entry(:domain, "a.com", %{description: "a" <> <<0>>}),
      entry(:domain, "b.com", %{raw: Enum.reduce(1..20_000, %{}, fn _, raw -> %{"a" => raw} end)})
    ]

    assert %{new: 1, rejected: 9, rejections: rejections} =
             Intel.ingest(source_fixture(), entries, @now)

    assert rejections == %{
             "of an address that is not public" => 3,
             "of a network written as one of its hosts" => 1,
             "of a network too large for this source" => 1,
             "whose value is not valid" => 2,
             "with a NUL character" => 1,
             "nested more than 1000 levels deep" => 1
           }
  end

  test "rejects a NUL character anywhere in the data, but not one that is written out" do
    nul = "a" <> <<0>>

    refused = [%{"a" => [%{"b" => nul}]}, %{"a" => %{nul => 1}}]
    written = %{"a" => [%{"b" => "a\\u0000", "\\u0000" => 1}]}

    entries =
      for {raw, n} <- Enum.with_index([written | refused]),
          do: entry(:domain, "evil#{n}.com", %{raw: raw, description: "\\u0000"})

    assert %{new: 1, rejections: %{"with a NUL character" => 2}} =
             Intel.ingest(source_fixture(), entries, @now)

    assert [%{raw: ^written, description: "\\u0000"}] = Repo.all(SourceReport)
  end

  test "stores the STIX identifier, and counts values that stix refuses" do
    entries = [
      entry(:ipv4, "198.51.100.3"),
      entry(:url, "http://evil.com/x|y"),
      entry(:md5, @md5)
    ]

    source = source_fixture(%{accepted_tags: [:documentation]})

    assert %{new: 3, without_stix_id: 1} = Intel.ingest(source, entries, @now)

    assert Repo.get_by!(Observable, type: :ipv4).stix_id ==
             "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"

    assert Repo.get_by!(Observable, type: :url).stix_id == nil
    {:ok, file} = Stix.V21.File.new(hashes: %{"MD5" => @md5})
    assert Repo.get_by!(Observable, type: :md5).stix_id == file.id
  end

  test "the record of a report is its own, or the latest version of its STIX object" do
    source = source_fixture()
    object = %{"id" => "indicator--1", "type" => "indicator", "name" => "Old"}

    stix = fn object ->
      [{:mapped, object}, entry(:ipv4, "8.8.8.8", %{raw: SourceObject.reference(object)})]
    end

    Intel.ingest(source_fixture(), stix.(%{object | "name" => "Of another source"}), @now)
    Intel.ingest(source, stix.(object) ++ [entry(:ipv4, "9.9.9.9")], @now)
    Intel.ingest(source, stix.(%{object | "name" => "New"}), @now)

    record = fn value ->
      Repo.one!(
        from r in SourceReport,
          join: o in assoc(r, :observable),
          where: r.source_id == ^source.id and o.value == ^value
      )
      |> Intel.record()
    end

    assert record.("8.8.8.8") == %{object | "name" => "New"}
    assert record.("9.9.9.9") == %{"v" => "9.9.9.9"}
  end

  describe "hash siblings" do
    @sha256 String.duplicate("b", 64)

    defp sample(attrs \\ %{}),
      do:
        [entry(:sha256, @sha256, attrs), entry(:md5, @md5, attrs)]
        |> Enum.map(&Map.put(&1, :sample, @sha256))

    defp links, do: Repo.aggregate("observable_links", :count)

    test "are linked, and a report on one scores them all" do
      Intel.ingest(source_fixture(%{provider: "abuse.ch"}), sample(), @now)
      assert links() == 2
      assert %{score: 80} = sha256 = Repo.get_by!(Observable, value: @sha256)

      # Another provider reports only the MD5.
      other = source_fixture(%{provider: "other", secrets: %{"key" => "secret"}})
      Intel.ingest(other, [entry(:md5, @md5)], @now)
      assert %{score: 90, verdict: :malicious} = Repo.get_by!(Observable, value: @sha256)

      [{assessed, _reasons}] = Intel.assess([sha256], @now)
      assert assessed.score == 90
      assert Enum.all?(assessed.source_reports, &(&1.source.secrets == nil))
      assert length(assessed.source_reports) == 2
    end

    test "count with a live report before an expired one of the same source" do
      source = source_fixture()
      ended = %{sample: @sha256, confidence: 95, expires_at: @now}
      live = %{sample: @sha256, confidence: 60}
      Intel.ingest(source, [entry(:md5, @md5, ended), entry(:sha256, @sha256, live)], @now)

      for observable <- Repo.all(Observable) do
        assert observable.score == 60
        assert [{%{score: 60}, _reasons}] = Intel.assess([observable], @now)
      end
    end

    test "are never split between batches" do
      singles = for n <- 1..999, do: entry(:ipv4, "8.8.#{div(n, 256)}.#{rem(n, 256)}")
      assert %{new: 1001} = Intel.ingest(source_fixture(), singles ++ sample(), @now)
      assert links() == 2
    end
  end

  test "a hash that several files share stays with the first, whose later hashes still join it" do
    source = source_fixture()
    sha1 = String.duplicate("c", 40)

    file = fn hashes ->
      for {type, value} <- hashes, do: entry(type, value, %{sample: inspect(hashes)})
    end

    md5 = &String.pad_leading("#{&1}", 32, "0")

    others =
      for n <- 1..50, do: file.(sha1: sha1, md5: md5.(n), sha256: String.duplicate(md5.(n), 2))

    batches =
      [file.(sha1: sha1, md5: @md5) | others] ++ [file.(sha1: sha1, md5: @md5, sha256: @sha256)]

    items = Enum.flat_map(batches, &(&1 ++ [{:cursor, %{}}]))
    assert %{new: 103} = Intel.ingest(source, items, @now)

    siblings = fn value ->
      Repo.all(
        from l in "observable_links",
          join: a in Observable,
          on: a.id == l.observable_id,
          join: b in Observable,
          on: b.id == l.linked_id,
          where: a.value == ^value,
          order_by: b.type,
          select: b.value
      )
    end

    assert siblings.(sha1) == [@md5, @sha256]
    assert siblings.(@md5) == [sha1, @sha256]
    assert siblings.(md5.(50)) == [String.duplicate(md5.(50), 2)]
  end

  test "a sample with several hashes of one type is stored unlinked" do
    entries =
      for n <- 1..2_000,
          {type, algorithm} <- [md5: :md5, sha1: :sha, sha256: :sha256, sha512: :sha512] do
        hash = algorithm |> :crypto.hash("file #{n}") |> Base.encode16(case: :lower)
        entry(type, hash, %{sample: "file--1"})
      end

    assert %{new: 8_000} = Intel.ingest(source_fixture(), entries, @now)
    assert Repo.aggregate("observable_links", :count) == 0
  end

  test "a source may accept tagged values, which are stored with their tags" do
    entries = [
      entry(:ipv4, "192.0.2.7"),
      entry(:ipv4, "10.0.0.1"),
      entry(:ipv6, "::ffff:8.8.8.8")
    ]

    source = source_fixture(%{accepted_tags: [:documentation]})

    assert %{new: 2, rejected: 1} = Intel.ingest(source, entries, @now)
    assert Repo.get_by!(Observable, value: "192.0.2.7").tags == [:documentation]
    assert Repo.get_by!(Observable, value: "8.8.8.8").type == :ipv4
  end

  test "tells confirmed reports from changed ones, and keeps the whole period" do
    source = source_fixture()
    Intel.ingest(source, [entry(:ipv4, "8.8.8.8"), entry(:ipv4, "9.9.9.9")], @now)
    later = days(@now, 3)

    entries = [entry(:ipv4, "8.8.8.8"), entry(:ipv4, "9.9.9.9", %{labels: ["asyncrat"]})]

    assert Intel.ingest(source, entries, later) ==
             %{
               new: 0,
               updated: 1,
               unchanged: 1,
               rejected: 0,
               without_stix_id: 0,
               skipped: 0,
               rejections: %{},
               by_type: %{}
             }

    assert %{first_seen: @now, last_seen: ^later} = Repo.get_by!(Observable, value: "8.8.8.8")
    assert Repo.aggregate(SourceReport, :count) == 2
    assert Repo.aggregate("report_days", :count) == 4
  end

  test "an older sighting does not move last seen back" do
    source = source_fixture()
    Intel.ingest(source, [entry(:ipv4, "8.8.8.8")], @now)
    old = days(@now, -5)
    Intel.ingest(source, [entry(:ipv4, "8.8.8.8", %{last_seen: old})], @now)
    assert %{first_seen: ^old, last_seen: @now} = Repo.one!(Observable)

    assert Repo.all(from d in "report_days", order_by: d.day, select: d.day) ==
             [~D[2026-12-15], ~D[2026-12-20]]
  end

  test "a second source raises the score and the strictest marking wins" do
    Intel.ingest(source_fixture(%{confidence: 60}), [entry(:ipv4, "8.8.8.8")], @now)

    assert %{new: 1} =
             Intel.ingest(
               source_fixture(%{confidence: 50, tlp: :amber}),
               [entry(:ipv4, "8.8.8.8")],
               @now
             )

    assert %{score: 70, verdict: :malicious, tlp: :amber} = Repo.one!(Observable)
  end

  test "the marking is the strictest that is live, or the last one when none is" do
    Intel.ingest(source_fixture(%{ttl_days: 2}), [entry(:ipv4, "8.8.8.8")], @now)
    amber = source_fixture(%{tlp: :amber, ttl_days: 1})
    Intel.ingest(amber, [entry(:ipv4, "8.8.8.8")], @now)

    marking = fn days ->
      now = DateTime.add(@now, days, :day)
      [{%{tlp: shown}, _reasons}] = Intel.assess([Repo.one!(Observable)], now)
      Intel.rescore(now)
      assert Repo.one!(Observable).tlp == shown
      shown
    end

    assert marking.(0) == :amber
    assert marking.(1) == :clear
    assert marking.(3) == :clear
  end

  test "a value first reported when it has expired keeps the marking of that report" do
    expired = %{last_seen: DateTime.add(@now, -40, :day), tlp: :red}
    Intel.ingest(source_fixture(), [entry(:ipv4, "8.8.8.8", expired)], @now)
    assert Repo.one!(Observable).tlp == :red
  end

  test "a value repeated in one feed is stored once" do
    entries = [entry(:domain, "evil.com"), entry(:domain, "EVIL.com.")]
    assert %{new: 1, rejected: 0} = Intel.ingest(source_fixture(), entries, @now)
  end

  test "reads entries in batches" do
    entries = Stream.map(1..2_500, &entry(:domain, "d#{&1}.com"))
    assert %{new: 2_500} = Intel.ingest(source_fixture(), entries, @now)
  end

  test "PostgreSQL finds an address inside a stored network" do
    Intel.ingest(source_fixture(), [entry(:ipv4_cidr, "1.10.16.0/20")], @now)
    {:ok, ip} = Ecto.Type.cast(Busybody.Intel.Inet, "1.10.17.5")
    query = from o in Observable, where: fragment("? >>= ?", o.ip, type(^ip, o.ip))
    assert [%{value: "1.10.16.0/20"}] = Repo.all(query)
  end

  test "refuses networks that are too large for the source" do
    entries = [
      entry(:ipv4_cidr, "8.0.0.0/12"),
      entry(:ipv4_cidr, "9.8.0.0/15"),
      entry(:ipv4_cidr, "9.9.0.0/16"),
      entry(:ipv6_cidr, "2a00::/31"),
      entry(:ipv6_cidr, "2a00:1450::/32")
    ]

    assert %{new: 2, rejected: 3} = Intel.ingest(source_fixture(), entries, @now)

    assert %{new: 4, rejected: 1} =
             Intel.ingest(source_fixture(%{min_ipv4_prefix: 12}), entries, @now)
  end

  test "one hostile entry does not stop the others" do
    entries = [
      entry(:domain, "a.com", %{description: "a" <> <<0>>}),
      entry(:domain, "b.com", %{raw: %{"x" => <<0>>}}),
      entry(:url, "http://c.com/" <> <<255>>),
      entry(:url, "http://d.com/" <> String.duplicate("a", 3_000)),
      entry(:domain, "e.com", %{description: String.duplicate("é", 5_000)})
    ]

    assert %{new: 1, rejected: 4} = Intel.ingest(source_fixture(), entries, @now)
    assert [%{description: description}] = Repo.all(SourceReport)
    assert String.length(description) == 500
  end

  describe "two objects of one source on the same value" do
    defp object(id, attrs \\ %{}),
      do: entry(:ipv4, "8.8.8.8", Map.put(attrs, :raw, %{"id" => id}))

    defp report, do: Repo.one!(SourceReport)

    test "in one batch, a whole entry beats a partial one" do
      Intel.ingest(source_fixture(), [object("a"), object("b", %{partial: true})], @now)
      assert %{partial: false, raw: %{"id" => "a"}} = report()
    end

    test "in one batch, a live entry beats a revoked one" do
      Intel.ingest(source_fixture(), [object("a"), object("b", %{revoked: true})], @now)
      assert %{raw: %{"id" => "a"}} = report()
      assert DateTime.after?(report().expires_at, @now)
    end

    test "another object revoked later leaves the stored report" do
      source = source_fixture()
      Intel.ingest(source, [object("a")], @now)

      assert %{unchanged: 1} =
               Intel.ingest(source, [object("b", %{revoked: true})], days(@now, 1))

      assert %{raw: %{"id" => "a"}, expires_at: expires_at} = report()
      assert DateTime.after?(expires_at, days(@now, 1))
    end

    test "another object that is partial leaves a live, whole report" do
      source = source_fixture()
      Intel.ingest(source, [object("a")], @now)

      assert %{unchanged: 1} =
               Intel.ingest(source, [object("b", %{partial: true})], days(@now, 1))

      assert %{partial: false, raw: %{"id" => "a"}} = report()
    end

    test "the same object revoked later expires its report" do
      source = source_fixture()
      Intel.ingest(source, [object("a")], @now)
      Intel.ingest(source, [object("a", %{revoked: true})], days(@now, 1))
      assert report().expires_at == days(@now, 1)
    end

    test "the same object changed to a partial pattern makes its report partial" do
      source = source_fixture()
      Intel.ingest(source, [object("a")], @now)
      Intel.ingest(source, [object("a", %{partial: true})], days(@now, 1))
      assert report().partial
    end
  end

  describe "items besides entries" do
    test "a cursor is saved with what came before it, and not after a failure" do
      source = source_fixture()

      items =
        Stream.concat([
          [entry(:ipv4, "8.8.8.8"), {:cursor, %{"at" => "first"}}, entry(:ipv4, "9.9.9.9")],
          Stream.map([:cut], fn _ -> raise "cut" end)
        ])

      assert_raise RuntimeError, "cut", fn -> Intel.ingest(source, items, @now) end

      assert Repo.get!(Source, source.id).cursor == %{"at" => "first"}
      assert Repo.get_by(Observable, value: "8.8.8.8")
      refute Repo.get_by(Observable, value: "9.9.9.9")
    end

    test "skipped objects are kept, the latest replacing the others, and counted by type" do
      source = source_fixture()
      malware = %{"type" => "malware", "id" => "malware--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061"}

      items = [
        {:skipped, "not mapped", Map.put(malware, "name", "a")},
        {:rejected, "pattern: not valid", "indicator"},
        {:rejected, "of an unknown shape", nil},
        {:skipped, "not mapped", Map.put(malware, "name", "b")}
      ]

      assert %{
               skipped: 2,
               rejected: 2,
               rejections: %{"pattern: not valid" => 1, "of an unknown shape" => 1},
               by_type: %{"malware" => %{"skipped" => 2}, "indicator" => %{"rejected" => 1}}
             } = Intel.ingest(source, items, @now)

      Intel.ingest(source, [{:skipped, "not mapped", Map.put(malware, "name", "c")}], @now)

      assert [%SourceObject{stix_id: id, type: "malware", reason: "not mapped", raw: raw}] =
               Repo.all(SourceObject)

      assert {id, raw["name"]} == {malware["id"], "c"}
    end
  end
end
