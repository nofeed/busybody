defmodule Busybody.AllowlistTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use Busybody.DataCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.SourcesFixtures

  alias Busybody.{Allowlist, Blocklists, Extractor, Intel}
  alias Busybody.Audit.Event

  @now ~U[2026-12-20 12:00:00.000000Z]

  setup do
    scope = user_scope_fixture()

    {blocklist, _token} =
      blocklist_fixture(scope, %{types: Intel.Normalise.types(), min_score: 0})

    %{scope: scope, blocklist: blocklist}
  end

  defp ingest(text) do
    entries =
      for %{type: type, value: value} <- Extractor.extract(text),
          do: %{type: type, value: value, raw: %{}}

    Intel.ingest(source_fixture(%{confidence: 90}), entries, @now)
  end

  defp allow(scope, text), do: Allowlist.add(scope, Extractor.extract(text), "Our office")

  defp values(blocklist) do
    Blocklists.reduce_while(blocklist, :txt, @now, [], fn
      {:version, _version}, acc -> {:cont, acc}
      {:rows, rows}, acc -> {:cont, acc ++ Enum.map(rows, & &1.value)}
    end)
  end

  test "an address keeps out itself and every network that overlaps it", context do
    ingest("8.8.8.8 8.8.0.0/16 9.9.9.9 9.9.0.0/24 1.1.1.1")
    allow(context.scope, "8.8.8.8 9.9.0.0/16")
    assert values(context.blocklist) == ["1.1.1.1"]
  end

  test "a domain that a person adds covers its subdomains, and nothing else", context do
    ingest("acme.com www.acme.com notacme.com http://acme.com/a")
    allow(context.scope, "acme.com")
    assert Enum.sort(values(context.blocklist)) == ["http://acme.com/a", "notacme.com"]
  end

  test "a domain that ships with busybody covers only itself", context do
    :ok = Allowlist.install_presets()
    ingest("github.io evil.github.io")
    assert values(context.blocklist) == ["evil.github.io"]
  end

  test "goes before manual includes", %{scope: scope, blocklist: blocklist} do
    :ok = Blocklists.put_entries(scope, blocklist, :include, Extractor.extract("8.8.8.8"))
    allow(scope, "8.8.8.8")
    assert values(blocklist) == []

    assert Blocklists.put_entries(scope, blocklist, :include, Extractor.extract("8.8.8.0/24")) ==
             {:error, {:allowlisted, "8.8.8.0/24", "Our office"}}
  end

  test "refuses a network written as one of its hosts, and the values with it", %{scope: scope} do
    assert allow(scope, "8.8.8.8 45.1.2.3/20") ==
             {:error, {:host_bits, "45.1.2.3/20", "45.1.0.0/20"}}

    assert allow(scope, "2a00:1450::1/64") ==
             {:error, {:host_bits, "2a00:1450::1/64", "2a00:1450::/64"}}

    assert Allowlist.list_added() == []
    refute Repo.exists?(from e in Event, where: e.action == "allowlist.add")
  end

  test "ships with public resolvers and large services, and can be installed again" do
    :ok = Allowlist.install_presets()
    first = Allowlist.count_presets()
    :ok = Allowlist.install_presets()
    assert Allowlist.count_presets() == first

    for {type, value, name} <- [
          {:ipv4, "1.1.1.1", "Cloudflare DNS"},
          {:ipv6, "2001:4860:4860::8888", "Google DNS"},
          {:ipv4, "104.16.0.1", "Cloudflare"},
          {:domain, "github.com", "GitHub"}
        ],
        do: assert(Allowlist.covering(type, value).name == name)

    assert Allowlist.covering(:ipv4, "45.9.148.1") == nil
  end

  test "installing the built-in list keeps what people added", %{scope: scope} do
    allow(scope, "1.1.1.1 45.9.148.1")
    :ok = Allowlist.install_presets()
    assert ["1.1.1.1", "45.9.148.1"] = Enum.map(Allowlist.list_added(), & &1.value)
  end

  test "changes are in the audit log, and the built-in list cannot be removed", %{scope: scope} do
    :ok = Allowlist.install_presets()
    :ok = Allowlist.remove(scope, "#{Allowlist.covering(:ipv4, "1.1.1.1").id}")
    assert Allowlist.covering(:ipv4, "1.1.1.1")

    allow(scope, "8.8.0.1")
    [entry] = Allowlist.list_added()
    :ok = Allowlist.remove(scope, "#{entry.id}")
    :ok = Allowlist.remove(scope, "#{entry.id}")
    assert Allowlist.list_added() == []

    assert Repo.all(
             from e in Event,
               where: like(e.action, "allowlist.%"),
               order_by: e.id,
               select: {e.action, e.details}
           ) == [
             {"allowlist.add", %{"values" => ["8.8.0.1"]}},
             {"allowlist.remove", %{"values" => ["8.8.0.1"]}}
           ]
  end

  test "takes 10,000 values at once" do
    values = for a <- 0..39, b <- 1..250, do: %{type: :ipv4, value: "45.1.#{a}.#{b}", tags: []}
    assert Allowlist.add(user_scope_fixture(), values, "Our office") == :ok
    assert length(Allowlist.list_added()) == 10_000
  end
end
