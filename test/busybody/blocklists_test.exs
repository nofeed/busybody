defmodule Busybody.BlocklistsTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use Busybody.DataCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.SourcesFixtures

  alias Busybody.{Allowlist, Blocklists, Extractor, Intel, Sources}
  alias Busybody.Audit.Event
  alias Busybody.Blocklists.Pull
  alias Busybody.Intel.Observable

  @now ~U[2026-12-20 12:00:00.000000Z]
  @all_types Busybody.Intel.Normalise.types()

  setup do
    %{scope: user_scope_fixture()}
  end

  defp ingest(value, attrs \\ %{}, source \\ source_fixture(%{confidence: 90})) do
    [%{type: type, value: value}] = Extractor.extract(value)
    Intel.ingest(source, [Map.merge(%{type: type, value: value, raw: %{}}, attrs)], @now)
    Repo.get_by!(Observable, type: type, value: value)
  end

  test "never lists a tagged value, even from a source that accepts it", %{scope: scope} do
    {blocklist, _token} = blocklist_fixture(scope, %{types: [:ipv4], min_score: 0})
    ingest("192.0.2.7", %{}, source_fixture(%{confidence: 90, accepted_tags: [:documentation]}))
    ingest("8.8.4.4")

    assert values(blocklist) == ["8.8.4.4"]
  end

  test "lists values whose tags say only how they are written", %{scope: scope} do
    {blocklist, _token} = blocklist_fixture(scope, %{types: [:domain, :url, :email]})
    values = ["evil.zz", "setup.sh", "http://evil.zz/", "bob@dc01.internal"]
    for value <- values, do: assert(%{tags: []} = ingest(value))

    assert Enum.sort(values(blocklist)) == Enum.sort(values)
  end

  test "never lists a network that overlaps a special range", %{scope: scope} do
    {blocklist, _token} = blocklist_fixture(scope, %{types: [:ipv4_cidr], min_score: 0})

    source =
      source_fixture(%{confidence: 90, min_ipv4_prefix: 12, accepted_tags: [:overlaps_private]})

    assert %{tags: [:overlaps_private]} = ingest("192.160.0.0/12", %{}, source)
    assert values(blocklist) == []
    assert put(scope, blocklist, :include, "10.0.0.0/7") == {:error, {:not_public, "10.0.0.0/7"}}
  end

  defp values(blocklist, now \\ @now), do: for(row <- pulled(blocklist, now), do: row.value)

  defp put(scope, blocklist, kind, text),
    do: Blocklists.put_entries(scope, blocklist, kind, Extractor.extract(text))

  defp actions, do: Repo.all(from e in Event, order_by: e.id, select: {e.action, e.subject})

  describe "a withdrawn source" do
    setup %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope, %{types: [:ipv4, :sha256]})
      %{bad: source_fixture(%{enabled: true, confidence: 90}), blocklist: blocklist}
    end

    test "takes off at once what only it reported, and gives it back", context do
      %{scope: scope, bad: bad, blocklist: blocklist} = context
      ingest("8.8.8.8", %{}, bad)
      ingest("9.9.9.9", %{}, bad)
      ingest("9.9.9.9", %{confidence: 80})
      ingest("8.8.4.4", %{}, bad)
      :ok = put(scope, blocklist, :include, "8.8.4.4")
      before = scores()

      assert Sources.withdraw(scope, bad.id, " Sent rubbish ", @now) == :ok
      assert values(blocklist) == ["8.8.4.4", "9.9.9.9"]
      assert Intel.rescore_source(bad.id, @now) == :ok
      assert values(blocklist) == ["8.8.4.4", "9.9.9.9"]
      assert scores() == %{"8.8.8.8" => 0, "9.9.9.9" => 80, "8.8.4.4" => 0}

      assert {"source.withdraw", %{"reason" => "Sent rubbish", "reports" => 3}} = last_event()

      assert Sources.restore(scope, bad.id) == :ok
      Intel.rescore_source(bad.id, @now)
      assert values(blocklist) == ["8.8.4.4", "8.8.8.8", "9.9.9.9"]
      assert scores() == before
      assert {"source.restore", %{}} = last_event()
      refute Sources.get(bad.id).enabled
    end

    test "matches no label", %{scope: scope, bad: bad} do
      {labelled, _} = blocklist_fixture(scope, %{labels: ["asyncrat"]})
      {later, _} = blocklist_fixture(scope, %{labels: ["asyncrat"]})
      ingest("8.8.8.8", %{labels: ["AsyncRAT"]}, bad)
      ingest("8.8.8.8")
      assert values(labelled) == ["8.8.8.8"]

      Sources.withdraw(scope, bad.id, "Wrong labels", @now)
      assert values(later) == []
    end

    test "leaves a file to the source of its other hash", context do
      %{scope: scope, bad: bad, blocklist: blocklist} = context
      [md5, sha256] = for n <- [32, 64], do: String.duplicate("a", n)
      hash = fn type, value -> %{type: type, value: value, raw: %{}, sample: "s"} end
      good = source_fixture(%{confidence: 75})
      Intel.ingest(bad, [hash.(:md5, md5), hash.(:sha256, sha256)], @now)
      Intel.ingest(good, [hash.(:md5, md5)], @now)
      assert scores() == %{md5 => 100, sha256 => 100}

      Sources.withdraw(scope, bad.id, "Not malware", @now)
      Intel.rescore_source(bad.id, @now)
      assert scores() == %{md5 => 75, sha256 => 75}
      # Only the withdrawn source named this hash.
      assert values(blocklist) == []
    end

    test "counts nothing that a fetch stores after it was withdrawn", context do
      %{scope: scope, bad: bad, blocklist: blocklist} = context
      Sources.withdraw(scope, bad.id, "Broken", @now)
      ingest("8.8.8.8", %{}, bad)
      assert values(blocklist) == []
      assert scores() == %{"8.8.8.8" => 0}
      assert Intel.count_live(@now) == 0
    end

    defp scores, do: Repo.all(from o in Observable, select: {o.value, o.score}) |> Map.new()

    defp last_event,
      do:
        Repo.one!(
          from e in Event, order_by: [desc: e.id], limit: 1, select: {e.action, e.details}
        )
  end

  describe "the filter" do
    test "selects by type, verdict and score", %{scope: scope} do
      ingest("8.8.8.8")
      ingest("9.9.9.9", %{confidence: 60})
      ingest("evil.com")

      {default, _} = blocklist_fixture(scope)
      assert values(default) == ["8.8.8.8"]

      {domains, _} = blocklist_fixture(scope, %{types: [:domain]})
      assert values(domains) == ["evil.com"]

      {suspicious, _} = blocklist_fixture(scope, %{verdicts: [:suspicious], min_score: 50})
      assert values(suspicious) == ["9.9.9.9"]

      {high, _} = blocklist_fixture(scope, %{min_score: 95})
      assert values(high) == []
      assert Blocklists.count(default, @now) == 1
    end

    defp from_providers(value, providers, attrs \\ %{}) do
      for provider <- providers,
          do: ingest(value, attrs, source_fixture(%{confidence: 90, provider: provider}))
    end

    test "counts each provider once, and a source without one as its own", %{scope: scope} do
      from_providers("8.8.8.1", ["abuse.ch"])
      from_providers("8.8.8.2", ["abuse.ch", "abuse.ch"])
      from_providers("8.8.8.3", ["abuse.ch", "Spamhaus"])
      from_providers("8.8.8.4", ["abuse.ch", nil])
      from_providers("8.8.8.5", [nil, nil, nil])

      listed =
        for min <- 1..4 do
          {blocklist, _token} = blocklist_fixture(scope, %{min_providers: min})
          blocklist |> values() |> Enum.map(&String.last/1) |> Enum.sort() |> Enum.join()
        end

      assert listed == ["12345", "345", "5", ""]
    end

    test "counts only providers whose report is live, and not withdrawn", %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope, %{min_providers: 2})
      from_providers("8.8.8.8", ["Spamhaus"])
      from_providers("8.8.8.8", ["abuse.ch"], %{expires_at: DateTime.add(@now, 1, :hour)})
      assert values(blocklist) == ["8.8.8.8"]
      assert Blocklists.count(blocklist, DateTime.add(@now, 1, :hour)) == 0

      withdrawn = source_fixture(%{enabled: true, confidence: 90})
      ingest("9.9.9.9", %{}, withdrawn)
      from_providers("9.9.9.9", ["Spamhaus"])
      assert "9.9.9.9" in values(blocklist)
      :ok = Sources.withdraw(scope, withdrawn.id, "Poisoned", @now)
      refute "9.9.9.9" in values(blocklist)
    end

    test "counts no provider whose report is partial, but every other one the score counts",
         context do
      {blocklist, _token} = blocklist_fixture(context.scope, %{min_providers: 2})
      from_providers("8.8.8.1", ["Spamhaus"])
      from_providers("8.8.8.1", ["abuse.ch"], %{partial: true})
      from_providers("8.8.8.2", ["Spamhaus"])
      ingest("8.8.8.2", %{}, source_fixture(%{confidence: 1}))
      from_providers("8.8.8.3", ["Spamhaus"])
      from_providers("8.8.8.3", ["abuse.ch"], %{tlp: :red})
      from_providers("8.8.8.4", ["Spamhaus"])
      ingest("8.8.8.4", %{}, source_fixture(%{confidence: 90, enabled: false}))

      assert values(blocklist) == ["8.8.8.2", "8.8.8.3", "8.8.8.4"]
    end

    test "counts the providers of a file's other hashes", %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope, %{types: [:sha256], min_providers: 2})
      [md5, sha256] = for length <- [32, 64], do: String.duplicate("a", length)
      entry = fn type, value -> %{type: type, value: value, raw: %{}, sample: sha256} end
      first = source_fixture(%{confidence: 90})
      Intel.ingest(first, [entry.(:md5, md5), entry.(:sha256, sha256)], @now)
      assert values(blocklist) == []

      ingest(md5)
      assert values(blocklist) == [sha256]
    end

    test "leaves own values on, however few providers report them", %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope, %{min_providers: 2})
      ingest("8.8.8.8")
      ingest("9.9.9.9")
      :ok = put(scope, blocklist, :include, "9.9.9.9")
      assert values(blocklist) == ["9.9.9.9"]
      assert Blocklists.count_by_providers(blocklist, @now) == {2, 1}
      assert Blocklists.count_kept_off(blocklist, @now) == 1
    end

    test "selects by label, in any case, from reports that still count", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope, %{labels: ["asyncrat"]})
      ingest("8.8.8.8", %{labels: ["AsyncRAT", "c2"]})
      ingest("8.8.4.4", %{labels: ["Emotet"]})
      ingest("9.9.9.9", %{labels: ["AsyncRAT"]}, source_fixture(%{confidence: 90, ttl_days: 1}))
      ingest("9.9.9.9")

      assert values(blocklist) == ["8.8.8.8", "9.9.9.9"]
      assert values(blocklist, DateTime.add(@now, 2, :day)) == ["8.8.8.8"]
    end

    test "takes a label only from a report that is shared and whole", %{scope: scope} do
      {green, _} = blocklist_fixture(scope, %{labels: ["emotet"]})
      {amber, _} = blocklist_fixture(scope, %{labels: ["emotet"], max_tlp: :amber})
      ingest("8.8.8.8")
      ingest("8.8.8.8", %{tlp: :amber, labels: ["Emotet"]})
      ingest("9.9.9.9")
      ingest("9.9.9.9", %{partial: true, labels: ["Emotet"]})

      assert values(green) == []
      assert values(amber) == ["8.8.8.8"]
    end

    test "leaves out what is marked more strictly", %{scope: scope} do
      ingest("8.8.8.8", %{tlp: :amber})
      {green, _} = blocklist_fixture(scope)
      {amber, _} = blocklist_fixture(scope, %{max_tlp: :amber})

      assert values(green) == []
      assert values(amber) == ["8.8.8.8"]
    end

    test "keeps a value that one source shares, whatever another says about it", %{scope: scope} do
      {green, _} = blocklist_fixture(scope)
      amber = %{confidence: 50, tlp: :amber, ttl_days: 1}
      ingest("8.8.8.8")
      ingest("8.8.8.8", %{}, source_fixture(amber))

      assert values(green) == ["8.8.8.8"]
      assert values(green, DateTime.add(@now, 2, :day)) == ["8.8.8.8"]
    end

    test "needs one report that is both shared and whole", %{scope: scope} do
      {green, _} = blocklist_fixture(scope)
      ingest("8.8.8.8", %{partial: true})
      ingest("8.8.8.8", %{tlp: :amber})
      assert values(green) == []
    end

    test "stops when the report that allowed it expires", %{scope: scope} do
      {green, _} = blocklist_fixture(scope)
      {later, _} = blocklist_fixture(scope)
      ingest("8.8.8.8", %{}, source_fixture(%{confidence: 90, ttl_days: 1}))
      ingest("8.8.8.8", %{tlp: :amber})
      assert values(green) == ["8.8.8.8"]
      assert values(later, DateTime.add(@now, 2, :day)) == []
    end

    test "never lists a value on partial reports alone", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)
      ingest("8.8.8.8", %{partial: true})
      assert values(blocklist) == []

      ingest("8.8.8.8", %{}, source_fixture(%{confidence: 60}))
      assert values(blocklist) == ["8.8.8.8"]
    end

    test "leaves out what has expired", %{scope: scope} do
      ingest("8.8.8.8")
      {blocklist, _} = blocklist_fixture(scope)
      {later, _} = blocklist_fixture(scope)
      assert values(blocklist, DateTime.add(@now, 29, :day)) == ["8.8.8.8"]
      assert values(later, DateTime.add(@now, 30, :day)) == []
    end

    test "follows scores down as reports age", %{scope: scope} do
      ingest("8.8.8.8")
      {blocklist, _} = blocklist_fixture(scope)
      later = DateTime.add(@now, 20, :day)

      assert Intel.rescore(later) == :ok
      assert Repo.get_by!(Observable, value: "8.8.8.8").score == 60
      assert values(blocklist, later) == []

      assert Intel.rescore(DateTime.add(@now, 31, :day)) == :ok
      assert %{score: 0, verdict: :unknown} = Repo.get_by!(Observable, value: "8.8.8.8")
    end
  end

  describe "manual entries" do
    test "includes are listed whatever the filter says, once", %{scope: scope} do
      ingest("8.8.8.8")
      {blocklist, _} = blocklist_fixture(scope)
      assert put(scope, blocklist, :include, "8.8.8.8 other.com") == :ok
      assert values(blocklist) == ["other.com", "8.8.8.8"]
    end

    test "private and reserved addresses cannot be included", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)

      assert put(scope, blocklist, :include, "8.8.8.8 10.0.0.1") ==
               {:error, {:not_public, "10.0.0.1"}}

      assert put(scope, blocklist, :include, "0.0.0.0/0") == {:error, {:not_public, "0.0.0.0/0"}}
      assert values(blocklist) == []
    end

    test "includes at most a /16 in IPv4 and a /32 in IPv6", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)

      for {allowed, refused} <- [
            {"45.1.0.0/16", "45.0.0.0/15"},
            {"2a00:1450::/32", "2a00:1450::/31"}
          ] do
        assert put(scope, blocklist, :include, "8.8.8.8 #{refused}") ==
                 {:error, {:too_large, refused}}

        assert put(scope, blocklist, :include, allowed) == :ok
        assert put(scope, blocklist, :exclude, refused) == :ok
      end

      assert Enum.sort(values(blocklist)) == ["2a00:1450::/32", "45.1.0.0/16"]
    end

    test "refuses a value that is not in its normal form", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)

      for {type, value} <- [
            ipv6_cidr: "::ffff:45.0.0.0/104",
            ipv6: "::ffff:8.8.8.8",
            ipv4_cidr: "45.1.2.3/24",
            domain: "Evil.com"
          ],
          kind <- [:include, :exclude] do
        assert Blocklists.put_entries(scope, blocklist, kind, [%{type: type, value: value}]) ==
                 {:error, {:invalid, value}}
      end

      assert Blocklists.get!(scope, blocklist.id).entries == []
    end

    test "takes tens of thousands of values at once", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)
      values = for a <- 1..200, b <- 1..100, do: %{type: :ipv4, value: "45.#{a}.#{b}.1"}
      assert Blocklists.put_entries(scope, blocklist, :include, values) == :ok
      assert Blocklists.count(blocklist, @now) == 20_000
    end

    test "takes a value that comes twice once", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)
      value = %{type: :ipv4, value: "8.8.8.8"}
      assert Blocklists.put_entries(scope, blocklist, :include, [value, value]) == :ok
      assert [%{value: "8.8.8.8"}] = Blocklists.get!(scope, blocklist.id).entries
    end

    test "a list made with values is not made when one is refused", %{scope: scope} do
      values = Extractor.extract("8.8.8.8 45.0.0.0/8")
      before = actions()

      assert Blocklists.create_with(scope, "A", values) == {:error, {:too_large, "45.0.0.0/8"}}
      assert Blocklists.list(scope) == []
      assert actions() == before

      assert {:ok, blocklist, token} = Blocklists.create_with(scope, "A", [hd(values)])
      assert %{name: "A", types: [], verdicts: []} = blocklist
      assert {:ok, _blocklist} = Blocklists.authenticate("a", token)
      assert values(blocklist) == ["8.8.8.8"]
      assert {:error, %Ecto.Changeset{}} = Blocklists.create_with(scope, "A", [hd(values)])
    end

    test "says which includes are not served, and why", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope, %{types: [:ipv4_cidr], min_score: 0})
      wide = source_fixture(%{confidence: 90, min_ipv4_prefix: 12})
      listed = ingest("44.0.0.0/12", %{}, wide)
      false_positive = ingest("9.9.9.9")
      assert put(scope, blocklist, :include, "8.8.8.8 1.1.1.1 9.9.9.0/24") == :ok

      large =
        for value <- ["45.0.0.0/8", listed.value] do
          %{blocklist_id: blocklist.id, kind: :include, type: :ipv4_cidr, value: value}
          |> Map.merge(%{ip: Intel.ip(:ipv4_cidr, value), inserted_at: @now, updated_at: @now})
        end

      Repo.insert_all(Blocklists.Entry, large)
      Intel.mark_false_positive(scope, false_positive)
      admin = user_scope_fixture()
      :ok = Allowlist.add(admin, Extractor.extract("8.8.8.0/24"), "Our office")

      # The filter serves 44.0.0.0/12, whatever the entry says.
      assert Blocklists.unserved(Blocklists.get!(scope, blocklist.id), @now) == %{
               {:ipv4, "8.8.8.8"} => {:allowlisted, "8.8.8.8", "Our office"},
               {:ipv4_cidr, "45.0.0.0/8"} => {:too_large, "45.0.0.0/8"},
               {:ipv4_cidr, "9.9.9.0/24"} => {:false_positive, "9.9.9.0/24"}
             }
    end

    test "refuses a network written as one of its hosts, and the values with it", %{scope: scope} do
      {blocklist, _} = blocklist_fixture(scope)

      for kind <- [:include, :exclude],
          {pasted, network} <- [
            {"45.1.2[.]3/20", "45.1.0.0/20"},
            {"2a00:1450::1/64", "2a00:1450::/64"}
          ] do
        assert put(scope, blocklist, kind, "8.8.8.8 #{pasted}") ==
                 {:error, {:host_bits, String.replace(pasted, "[.]", "."), network}}
      end

      assert put(scope, blocklist, :include, "45.1.0.0/20 45.1.2.3/20") ==
               {:error, {:host_bits, "45.1.2.3/20", "45.1.0.0/20"}}

      assert Blocklists.get!(scope, blocklist.id).entries == []
      refute Enum.any?(actions(), fn {action, _} -> action =~ ~r/include|exclude/ end)

      assert put(scope, blocklist, :include, "45.1.0.0/20 45.1.2.3/32") == :ok
    end

    test "an exclude keeps out the value and every network that overlaps it", %{scope: scope} do
      for value <- ["8.8.8.8", "8.8.0.0/16", "9.9.0.0/16", "9.9.9.9", "1.1.1.1"],
          do: ingest(value)

      {blocklist, _} = blocklist_fixture(scope)

      assert put(scope, blocklist, :exclude, "8.8.8.8 9.9.0.0/16") == :ok
      assert values(blocklist) == ["1.1.1.1"]
    end

    test "a value is either included or excluded, and can be removed", %{scope: scope} do
      ingest("8.8.8.8")
      {blocklist, _} = blocklist_fixture(scope)
      put(scope, blocklist, :include, "8.8.8.8")
      put(scope, blocklist, :exclude, "8.8.8.8")
      assert [%{kind: :exclude} = entry] = Blocklists.get!(scope, "#{blocklist.id}").entries
      assert values(blocklist) == []

      assert Blocklists.delete_entry(scope, blocklist, "#{entry.id}") == :ok
      assert Blocklists.delete_entry(scope, blocklist, "#{entry.id}") == :ok
      assert values(blocklist) == ["8.8.8.8"]
    end
  end

  describe "false positives" do
    test "are off every blocklist, even when included by hand", %{scope: scope} do
      observable = ingest("8.8.8.8")
      ingest("8.8.0.0/16")
      ingest("8.8.4.4")
      {blocklist, _} = blocklist_fixture(scope)
      {other, _} = blocklist_fixture(scope, %{min_score: 0})
      put(scope, blocklist, :include, "8.8.8.8")

      assert Intel.mark_false_positive(scope, observable) == :ok
      assert values(blocklist) == ["8.8.4.4"]
      assert values(other) == ["8.8.4.4"]

      assert Intel.unmark_false_positive(scope, observable) == :ok
      assert values(blocklist) == ["8.8.4.4", "8.8.8.8", "8.8.0.0/16"]
    end

    test "a network that is one does not clear the addresses inside it", %{scope: scope} do
      network = ingest("8.8.0.0/16")
      ingest("8.8.8.8")
      {blocklist, _} = blocklist_fixture(scope)
      Intel.mark_false_positive(scope, network)
      assert values(blocklist) == ["8.8.8.8"]
    end

    test "are recorded once, with who decided", %{scope: scope} do
      observable = ingest("8.8.8.8")
      Intel.mark_false_positive(scope, observable)
      Intel.mark_false_positive(scope, observable)
      Intel.unmark_false_positive(scope, observable)
      Intel.unmark_false_positive(scope, observable)

      assert actions() == [
               {"false_positive.mark", "8.8.8.8"},
               {"false_positive.unmark", "8.8.8.8"}
             ]

      assert [%{actor: actor} | _] = Repo.all(Event)
      assert actor == scope.user.email
    end
  end

  describe "prune_pulls/1" do
    defp pull(blocklist, client, days_ago),
      do:
        Blocklists.record_pull(blocklist, client, "8.8.4.4", DateTime.add(@now, -days_ago, :day))

    defp clients(scope, blocklist),
      do: Enum.map(Blocklists.get!(scope, "#{blocklist.id}").pulls, & &1.user_agent)

    test "deletes pulls older than 90 days, but never the latest of a list", %{scope: scope} do
      {busy, _token} = blocklist_fixture(scope)
      {quiet, _token} = blocklist_fixture(scope)
      for days <- [1, 89, 91], do: pull(busy, "busy #{days}", days)
      for days <- [100, 101], do: pull(quiet, "quiet #{days}", days)

      assert Blocklists.prune_pulls(@now) == 2
      assert clients(scope, busy) == ["busy 1", "busy 89"]
      assert clients(scope, quiet) == ["quiet 100"]
    end

    test "keeps the newest 1,000 of each list, and a page loads no more", %{scope: scope} do
      {busy, _token} = blocklist_fixture(scope)
      {quiet, _token} = blocklist_fixture(scope)

      rows =
        for n <- 1..1002 do
          %{
            blocklist_id: busy.id,
            user_agent: "client #{n}",
            ip: "8.8.4.4",
            pulled_at: DateTime.add(@now, -n, :second)
          }
        end

      Repo.insert_all(Pull, rows)
      pull(quiet, "quiet", 1)
      newest = for n <- 1..1000, do: "client #{n}"

      assert clients(scope, busy) == newest
      assert Blocklists.prune_pulls(@now) == 2
      assert clients(scope, busy) == newest
      assert clients(scope, quiet) == ["quiet"]
    end
  end

  describe "access" do
    test "needs the current token", %{scope: scope} do
      {%{id: id, slug: slug} = blocklist, token} = blocklist_fixture(scope)
      assert "bb_feed_" <> _ = token
      assert {:ok, %{id: ^id}} = Blocklists.authenticate(slug, token)
      assert Blocklists.authenticate(slug, "wrong") == {:error, :unauthorized}
      assert Blocklists.authenticate("nope", token) == {:error, :unauthorized}

      {:ok, rotated, new_token} = Blocklists.rotate_token(scope, blocklist)
      assert Blocklists.authenticate(slug, token) == {:error, :unauthorized}
      assert {:ok, %{id: ^id}} = Blocklists.authenticate(slug, new_token)
      refute rotated.token_hash =~ new_token
    end
  end

  test "refuses a bad address, a taken one, and half a filter", %{scope: scope} do
    {blocklist, _} = blocklist_fixture(scope)

    assert {:error, changeset} =
             Blocklists.create(scope, %{name: "A", slug: "../x", types: []}, 0)

    assert %{slug: [_], types: [_]} = errors_on(changeset)

    assert {:error, changeset} =
             Blocklists.create(scope, %{name: "A", slug: "a", verdicts: []}, 0)

    assert %{verdicts: [_]} = errors_on(changeset)

    {empty, _} = blocklist_fixture(scope, %{types: [], verdicts: []})
    assert {:error, changeset} = Blocklists.update(scope, empty, %{types: [:ipv4]}, 0)
    assert %{verdicts: [_]} = errors_on(changeset)

    assert {:error, changeset} = Blocklists.create(scope, %{name: "B", slug: blocklist.slug}, 0)
    assert %{slug: ["has already been taken"]} = errors_on(changeset)
  end

  test "records every change, without the token", %{scope: scope} do
    {%{slug: slug} = blocklist, _} = blocklist_fixture(scope, %{types: @all_types})
    {:ok, blocklist} = Blocklists.update(scope, blocklist, %{min_score: 50}, 0)
    {:ok, blocklist, _token} = Blocklists.rotate_token(scope, blocklist)
    put(scope, blocklist, :exclude, "8.8.8.8")
    {:ok, _} = Blocklists.delete(scope, blocklist)
    assert {:error, _} = Blocklists.delete(scope, blocklist)

    assert actions() ==
             for(
               action <- ~w(create update rotate_token exclude delete),
               do: {"blocklist.#{action}", slug}
             )

    assert [_, %{details: %{"min_score" => 50}}, %{details: rotated} | _] =
             Repo.all(from e in Event, order_by: e.id)

    assert rotated == %{}
  end

  test "an audit event cannot be changed", %{scope: scope} do
    blocklist_fixture(scope)
    assert_raise Postgrex.Error, ~r/cannot be changed/, fn -> Repo.delete_all(Event) end
  end

  test "the audit log cannot be emptied at once" do
    assert_raise Postgrex.Error, ~r/cannot be changed/, fn ->
      Repo.query!("TRUNCATE audit_events")
    end
  end

  for {table, columns, values} <- [
        {"observables", "type, value", "'ipv4_cidr', '0.0.0.0/0'"},
        {"blocklist_entries", "blocklist_id, kind, type, value",
         "1, 'include', 'ipv4_cidr', '0.0.0.0/0'"},
        {"allowlist_entries", "name, preset, type, value", "'a', false, 'ipv4', '8.8.8.8'"}
      ] do
    test "#{table} takes no address without its ip" do
      assert_raise Postgrex.Error, ~r/ip_is_value/, fn ->
        Repo.query!("""
        INSERT INTO #{unquote(table)} (#{unquote(columns)}, inserted_at, updated_at)
        VALUES (#{unquote(values)}, now(), now())
        """)
      end
    end
  end
end
