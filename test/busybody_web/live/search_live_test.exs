defmodule BusybodyWeb.SearchLiveTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false

  use ExUnitProperties
  use Mimic

  import Busybody.Generators, except: [source: 1]
  import Busybody.SourcesFixtures
  import Phoenix.LiveViewTest

  alias Busybody.{Allowlist, Blocklists, Extractor, Intel, Repo, Search, Sources}
  alias Busybody.Intel.{Normalise, Observable}

  test "needs a signed-in user", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/")
  end

  describe "signed in" do
    setup :register_and_log_in_user

    setup do
      source = source_fixture(%{name: "ThreatFox", confidence: 90})

      Intel.ingest(
        source,
        [
          %{type: :ipv4, value: "8.8.8.8", raw: %{}, labels: ["AsyncRAT", "botnet C2"]},
          %{type: :domain, value: "evil.com", raw: %{}, confidence: 40}
        ],
        DateTime.utc_now()
      )

      :ok
    end

    defp search(view, text) do
      view |> form("#search-form", search: %{paste: text}) |> render_submit()
      render_async(view, 10_000)
    end

    test "shows the feeds and the newest values until somebody searches", context do
      %{conn: conn, scope: scope} = context
      off = source_fixture(%{name: "Off", enabled: false})

      {:ok, on} =
        source_fixture(%{name: "On"}) |> Ecto.Changeset.change(enabled: true) |> Repo.update()

      now = DateTime.utc_now()

      expired = %{
        type: :domain,
        value: "old.example",
        raw: %{},
        expires_at: DateTime.add(now, -1)
      }

      Intel.ingest(on, [%{type: :domain, value: "new.example", raw: %{}}, expired], now)
      assert %{values: 1} = scope |> Sources.overview(now) |> Enum.find(&(&1.source.id == on.id))

      {:ok, view, _html} = live(conn, ~p"/")
      assert has_element?(view, "#feed-#{on.id}", ~r/1\s+value\s/)
      assert has_element?(view, "#feed-#{on.id}", "Not run yet")
      refute has_element?(view, "#feed-#{off.id}")
      assert has_element?(view, "#newest h2", "Newest of 3 known values")
      assert has_element?(view, "#newest-rows tr:first-child a", "new[.]example")
      refute has_element?(view, "#newest-rows", "old[.]example")
      refute has_element?(view, "#newest-rows input")

      search(view, "evil.com")
      refute has_element?(view, "#overview")
    end

    test "shows an analyst the newest values, but not how the feeds do" do
      analyst = Busybody.AccountsFixtures.user_fixture(%{role: :analyst})
      {:ok, view, _html} = build_conn() |> log_in_user(analyst) |> live(~p"/")
      assert has_element?(view, "#newest-rows a", "evil[.]com")
      refute has_element?(view, "#feeds")
    end

    test "notes a value that every source names only with another condition", %{conn: conn} do
      Intel.ingest(
        source_fixture(%{confidence: 90}),
        [%{type: :domain, value: "partial.example", raw: %{}, partial: true}],
        DateTime.utc_now()
      )

      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "partial.example evil.com")
      assert has_element?(view, "#known-rows tr", "partial[.]example")
      assert has_element?(view, "#known-rows tr", "only with another condition, so not blocked")
      assert has_element?(view, "#known-rows tr", ~r/partial\[\.\]example.*only with/s)
      assert has_element?(view, "#known-rows tr", "evil[.]com")
      refute has_element?(view, "#known-rows tr", ~r/evil\[\.\]com.*only with/s)
    end

    test "cuts what an indicator is linked to to 200 characters", %{conn: conn} do
      Intel.ingest(
        source_fixture(),
        [%{type: :domain, value: "long.example", raw: %{}, labels: [String.duplicate("l", 201)]}],
        DateTime.utc_now()
      )

      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "long.example")
      assert has_element?(view, "#known-rows td", String.duplicate("l", 200))
      refute has_element?(view, "#known-rows td", String.duplicate("l", 201))
    end

    test "starts empty", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      assert has_element?(view, "#search-form")
      refute has_element?(view, "#search-summary")
      refute has_element?(view, "#search-filters")
    end

    test "shows what is known and what is not", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8[.]8, evil.com\nhxxp://other.com/a")

      assert has_element?(view, "#search-summary", "Found 3 indicators: 1 Domain, 1 IPv4, 1 URL.")
      assert has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
      assert has_element?(view, "#known-rows tr", "Malicious · 90")
      assert has_element?(view, "#known-rows tr", "AsyncRAT, botnet C2")
      assert has_element?(view, "#known-rows tr", "Suspicious · 40")
      assert has_element?(view, "#missing-rows tr", "hxxp://other[.]com/a")
    end

    test "shows every value defanged, and copies the plain one", %{conn: conn} do
      Intel.ingest(
        source_fixture(),
        [%{type: :ipv6_cidr, value: "2a00:1450::/32", raw: %{}}],
        DateTime.utc_now()
      )

      for paste <- [
            "8.8.8.0/24 2a00:1450::1 anna@evil.zz 10.1.2.3 setup.sh",
            "8[.]8[.]8[.]0/24 2a00[:]1450[:][:]1 anna[@]evil[.]zz 10[.]1[.]2[.]3 setup.sh"
          ] do
        {:ok, view, _html} = live(conn, ~p"/")
        search(view, paste)

        for {row, shown, plain} <- [
              {"#known-rows tr", "8[.]8[.]8[.]8", "8.8.8.8"},
              {"#known-rows tr", "2a00[:]1450[:][:]/32", "2a00:1450::/32"},
              {"#missing-rows tr", "8[.]8[.]8[.]0/24", "8.8.8.0/24"},
              {"#missing-rows tr", "anna[@]evil[.]zz", "anna@evil.zz"},
              {"#internal-rows tr", "10[.]1[.]2[.]3", "10.1.2.3"},
              {"#unsure-rows tr", "setup[.]sh", "setup.sh"}
            ] do
          assert has_element?(view, row, shown)
          refute has_element?(view, row, plain)
          assert has_element?(view, ~s(#{row} button[data-copy="#{plain}"]))
        end

        assert has_element?(view, "#known-rows tr", "inside 8[.]8[.]8[.]0/24")
        assert has_element?(view, "#known-rows tr", "contains 2a00[:]1450[:][:]1")
      end
    end

    test "shows a false positive, and a network that contains one", %{conn: conn, scope: scope} do
      entries = [
        %{type: :ipv4, value: "45.1.2.3", raw: %{}},
        %{type: :ipv4_cidr, value: "45.1.0.0/16", raw: %{}}
      ]

      Intel.ingest(source_fixture(%{confidence: 90}), entries, DateTime.utc_now())

      [address, network] =
        for %{value: value} <- entries, do: Repo.get_by!(Observable, value: value)

      Intel.mark_false_positive(scope, address)
      {:ok, view, _html} = live(conn, ~p"/")

      for rows <- ["#newest-rows", "#known-rows"] do
        if rows == "#known-rows", do: search(view, "45.1.2.3 45.1.9.9")
        address_row = "#{rows} tr:has(#last-seen-#{address.id})"
        assert has_element?(view, address_row, ~r/False positive\s+90/)
        refute has_element?(view, address_row, "Malicious")

        assert has_element?(
                 view,
                 "#{rows} tr:has(#last-seen-#{network.id})",
                 ~r/Malicious · 90\s+contains a false positive/
               )
      end

      assert has_element?(view, "#covered-rows tr", "contains a false positive")
    end

    test "shows what the team decided about a value, in every group", %{conn: conn, scope: scope} do
      :ok = Allowlist.add(scope, [%{type: :domain, value: "ours.com"}], "Our site")
      {:ok, list, _token} = Blocklists.create(scope, %{name: "Firewall", slug: "firewall"}, 0)
      always = [%{type: :ipv4, value: "45.9.148.3"}]
      never = [%{type: :domain, value: "evil.com"}, %{type: :ipv4, value: "10.1.2.3"}]
      :ok = Blocklists.put_entries(scope, list, :include, always)
      :ok = Blocklists.put_entries(scope, list, :exclude, never)

      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "45.9.148.4")
      assert has_element?(view, "#missing", "No source has reported these.")
      refute has_element?(view, "#missing", "your team")

      search(view, "45.9.148.3 45.9.148.4 www.ours.com evil.com 10.1.2.3")
      assert has_element?(view, "#missing", "your team has a rule for some of them")

      for {row, rule} <- [
            {"#missing-ipv4-45\\.9\\.148\\.3", ~r/Always on\s+Firewall/},
            {"#missing-domain-www\\.ours\\.com", ~r/Never blocked:\s+Our site/},
            {"#known-rows tr", ~r/Never on\s+Firewall/},
            {"#internal-rows tr", ~r/Never on\s+Firewall/}
          ],
          do: assert(has_element?(view, row, rule))

      refute has_element?(view, "#missing-ipv4-45\\.9\\.148\\.4", ~r/Always|Never/)
    end

    test "makes as many queries for 1,000 values as for one", %{conn: conn, scope: scope} do
      {:ok, list, _token} = Blocklists.create(scope, %{name: "Firewall", slug: "firewall"}, 0)
      values = for a <- 1..4, b <- 1..250, do: %{type: :ipv4, value: "45.9.#{a}.#{b}"}
      :ok = Blocklists.put_entries(scope, list, :include, values)
      {:ok, view, _html} = live(conn, ~p"/")
      test = self()

      :telemetry.attach(
        test,
        [:busybody, :repo, :query],
        fn _event, _measurements, _metadata, _config -> send(test, :query) end,
        nil
      )

      on_exit(fn -> :telemetry.detach(test) end)

      search(view, "45.9.1.1")
      one = count_queries(0)
      assert one > 0
      search(view, Enum.map_join(values, " ", & &1.value))
      assert count_queries(0) == one
      assert has_element?(view, "#missing-ipv4-45\\.9\\.4\\.250", "Always on")
    end

    defp count_queries(count) do
      receive do
        :query -> count_queries(count + 1)
      after
        0 -> count
      end
    end

    test "opens a result in a new tab, so that the search stays", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      assert has_element?(view, "#newest-rows a:not([target])", "evil[.]com")

      Intel.ingest(
        source_fixture(),
        [%{type: :ipv4_cidr, value: "45.1.0.0/16", raw: %{}}],
        DateTime.utc_now()
      )

      search(view, "evil.com 45.1.2.3")
      link = ~s(a[target=_blank][rel=noopener][aria-label$="opens in a new tab"])
      assert has_element?(view, "#known-rows " <> link, "evil[.]com")
      assert has_element?(view, "#covered-rows " <> link, "45[.]1[.]0[.]0/16")
    end

    defp save(view, name) do
      view |> form("#save-form", list: %{name: name}) |> render_submit()
      render_async(view, 10_000)
    end

    defp tick(view, row, ticked?) do
      params = if ticked?, do: %{"value" => "on"}, else: %{}
      view |> element(row <> " input[type=checkbox]") |> render_click(params)
    end

    defp saved_values(scope, name) do
      %{id: id} = Enum.find(Blocklists.list(scope), &(&1.name == name))
      blocklist = Blocklists.get!(scope, "#{id}")
      assert %{types: [], verdicts: []} = blocklist
      blocklist.entries |> Enum.map(& &1.value) |> Enum.sort()
    end

    test "saves the pasted values that are ticked, and shows the token once", %{
      conn: conn,
      scope: scope
    } do
      Intel.ingest(
        source_fixture(),
        [%{type: :ipv4_cidr, value: "9.9.0.0/16", raw: %{}}],
        DateTime.utc_now()
      )

      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.0/24 other.com 10.0.0.1 and 9.9.9.9\nran setup.sh from 1.2.3.4/24")

      assert has_element?(view, "#covered-rows tr", "9[.]9[.]9[.]9")
      assert has_element?(view, "#covered-rows tr", "9[.]9[.]0[.]0/16")
      assert has_element?(view, "#save-form button", "Save 4 values")

      # Only related to what was pasted.
      for value <- ["8[.]8[.]8[.]8", "9[.]9[.]0[.]0/16"] do
        assert has_element?(view, "#known-rows tr", value)
      end

      refute has_element?(view, "#known-rows input")
      refute has_element?(view, "#internal-rows input")

      for {row, ticked?} <- [
            {"#missing-ipv4_cidr-8\\.8\\.8\\.0\\/24", true},
            {"#missing-ipv4-1\\.2\\.3\\.4", true},
            {"#missing-ipv4_cidr-1\\.2\\.3\\.0\\/24", false},
            {"#missing-domain-setup\\.sh", false}
          ],
          do: assert(has_element?(view, row <> " input[checked]") == ticked?)

      save(view, "First")
      assert saved_values(scope, "First") == ["1.2.3.4", "8.8.8.0/24", "9.9.9.9", "other.com"]
      assert has_element?(view, "#saved a", "First")
      assert has_element?(view, "#saved #token-url", "/feeds/first.txt?token=bb_feed_")

      tick(view, "#missing-ipv4_cidr-1\\.2\\.3\\.0\\/24", true)
      tick(view, "#missing-domain-setup\\.sh", true)
      tick(view, "#missing-ipv4-1\\.2\\.3\\.4", false)
      tick(view, "#missing-domain-other\\.com", false)
      save(view, "Second")
      assert saved_values(scope, "Second") == ["1.2.3.0/24", "8.8.8.0/24", "9.9.9.9", "setup.sh"]

      {:ok, view, _html} = live(conn, ~p"/")
      refute has_element?(view, "#new-token")
    end

    test "leaves out what may not be blocked, and says why", %{conn: conn, scope: scope} do
      :ok = Allowlist.add(scope, Extractor.extract("ours.example"), "Our office")
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "www.ours.example 45.0.0.0/8 8.8.8.8")

      assert has_element?(view, "#save-form button", "Save 1 value")
      assert has_element?(view, "#left-out h3", "2 values left out")
      assert has_element?(view, "#left-out li", "www[.]ours[.]example is never blocked")
      assert has_element?(view, "#left-out li", "45[.]0[.]0[.]0/8 is too large")
      refute has_element?(view, "#missing-rows input")

      # The rules may change while the page is open.
      :ok = Allowlist.add(scope, Extractor.extract("8.8.8.8"), "Our office")
      save(view, "Late")
      assert has_element?(view, "#flash-error", "8[.]8[.]8[.]8 is never blocked")
      assert Blocklists.list(scope) == []
      refute has_element?(view, "#saved")
    end

    test "counts and saves all that the filters show, not only the rows on the page", %{
      conn: conn,
      scope: scope
    } do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.8 " <> Enum.map_join(1..1_001, " ", &"v#{&1}.example.com"))
      assert has_element?(view, "#save-form button", "Save 1002 values")
      refute has_element?(view, "#hidden-ticks")

      view
      |> form("#search-filters")
      |> render_change(%{types: ["Domain"], verdicts: ["malicious", "missing"]})

      assert has_element?(view, "#save-form button", "Save 1001 values")
      assert has_element?(view, "#hidden-ticks", "1 ticked value is hidden by the filters")
      save(view, "Domains")
      assert length(saved_values(scope, "Domains")) == 1_001

      view |> form("#search-filters") |> render_change(%{types: ["IPv4"], verdicts: ["missing"]})
      assert has_element?(view, "#save-form button[disabled]", "Save 0 values")
      assert has_element?(view, "#hidden-ticks", "1002 ticked values are hidden by the filters")
    end

    test "saves nothing that a page makes up, and says what is wrong with a name", %{
      conn: conn,
      scope: scope
    } do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.8")

      for place <- ["1", "-1", "x", "evil.com"],
          do: render_click(view, "tick", %{"place" => place, "value" => "evil.com"})

      assert has_element?(view, "#save-form button", "Save 1 value")
      refute has_element?(view, "#hidden-ticks")
      save(view, "Mine")
      assert saved_values(scope, "Mine") == ["8.8.8.8"]

      save(view, "Mine")
      assert has_element?(view, "#save-form", "has already been taken")
      assert has_element?(view, "#save-form input[value=Mine]")
      assert length(Blocklists.list(scope)) == 1

      tick(view, "#known-rows", false)
      render_submit(view, "save_values", %{"list" => %{"name" => "Empty"}})
      assert has_element?(view, "#flash-error", "Tick at least one value")
      assert length(Blocklists.list(scope)) == 1
    end

    @tag :property_db
    property "a network written as one of its hosts is saved only when ticked", %{
      conn: conn,
      scope: scope
    } do
      {:ok, view, _html} = live(conn, ~p"/")

      check all ip <- ipv4_tuple(:public),
                prefix <- integer(16..31),
                {network, ^prefix} = zero_host({ip, prefix}),
                network != ip,
                host = ip |> :inet.ntoa() |> to_string(),
                raw <- defanged("#{host}/#{prefix}"),
                tick? <- boolean(),
                name <- string(?a..?z, length: 20),
                max_runs: runs(:db) do
        network = cidr_text({network, prefix})
        search(view, "seen on #{raw} today")

        # The host may be public in a network that isn't wholly so, which can't be saved.
        box = ~s(tr[id="missing-ipv4_cidr-#{network}"] input)

        if tick? and has_element?(view, box),
          do: view |> element(box) |> render_click(%{"value" => "on"})

        ticked? = tick? and has_element?(view, box)

        save(view, name)

        assert saved_values(scope, name) ==
                 Enum.sort([host | if(ticked?, do: [network], else: [])])
      end
    end

    test "a save that fails logs no value", %{conn: conn, scope: scope} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "private words secret.example.com broken.example.com")
      tick(view, "#missing-domain-secret\\.example\\.com", false)

      Repo.query!(
        "ALTER TABLE blocklist_entries ADD CONSTRAINT unbroken CHECK (value NOT LIKE 'broken%')"
      )

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          save(view, "Broken")
          assert has_element?(view, "#flash-error", "the blocklist was not saved")
          assert has_element?(view, "#save-form button:not([disabled])")
        end)

      assert log =~ "Saving a blocklist raised Postgrex.Error, check_violation"
      refute log =~ "private words"
      refute log =~ "example.com"
      assert Blocklists.list(scope) == []
    end

    test "highlights every value in the pasted text, defanged", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      refute has_element?(view, "#pasted")

      search(view, "🚨 <b>evil.com</b>, evil[.]com\nand 45.1.2.3/20 from 10.0.0.1 été")

      pasted = view |> element("#pasted pre") |> render() |> LazyHTML.from_fragment()

      assert LazyHTML.text(pasted) ==
               "🚨 <b>evil[.]com</b>, evil[.]com\nand 45[.]1[.]2[.]3/20 from 10[.]0[.]0[.]1 été"

      assert pasted |> LazyHTML.query("mark") |> Enum.map(&LazyHTML.text/1) ==
               ["evil[.]com", "evil[.]com", "45[.]1[.]2[.]3/20", "10[.]0[.]0[.]1"]

      search(view, "nothing here")
      refute has_element?(view, "#pasted")
    end

    test "highlights names under unknown top-level domains where the text has them", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")

      search(
        view,
        "é see evil[.]zz and foo.zz now\nevil.com.zz,  8.8.8.8\nat http://evil.com.zz/a."
      )

      pasted = view |> element("#pasted pre") |> render() |> LazyHTML.from_fragment()

      assert LazyHTML.text(pasted) ==
               "é see evil[.]zz and foo.zz now\nevil[.]com[.]zz,  8[.]8[.]8[.]8\n" <>
                 "at hxxp://evil[.]com[.]zz/a."

      assert pasted |> LazyHTML.query("mark") |> Enum.map(&LazyHTML.text/1) ==
               ["evil[.]zz", "evil[.]com[.]zz", "8[.]8[.]8[.]8", "hxxp://evil[.]com[.]zz/a"]
    end

    test "highlights the first 1,000 values, and counts all", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, Enum.map_join(1..1_001, " ", &"v#{&1}.example.com"))

      assert has_element?(view, "#pasted", "Showing the first 1000 of 1001.")
      assert has_element?(view, "#pasted mark", "v1000[.]example[.]com")
      refute has_element?(view, "#pasted", "v1001")
    end

    test "filters by type and verdict", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.8 evil.com other.com")
      filter = &render_change(element(view, "#search-filters"), &1)

      filter.(%{types: ["Domain"], verdicts: ["malicious", "suspicious", "missing"]})
      refute has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
      assert has_element?(view, "#known-rows tr", "evil[.]com")
      assert has_element?(view, "#missing-rows tr", "other[.]com")

      filter.(%{types: ["Domain", "IPv4"], verdicts: ["malicious"]})
      assert has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
      refute has_element?(view, "#known-rows tr", "evil[.]com")
      refute has_element?(view, "#missing")

      # What a browser sends when no box is ticked.
      render_change(view, "filter", %{})
      assert has_element?(view, "#all-hidden")
      assert has_element?(view, "#search-filters", "IPv4")
    end

    test "filters without looking anything up again", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.8 evil.com")

      allow(Search, self(), view.pid)
      reject(&Search.lookup/2)

      view
      |> element("#search-filters")
      |> render_change(%{types: ["Domain"], verdicts: ["suspicious"]})

      assert has_element?(view, "#known-rows tr", "evil[.]com")
      refute has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
    end

    test "says when the text holds no indicator", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "hello")
      assert has_element?(view, "#search-summary", "No indicator found")
    end

    test "refuses too much text", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, String.duplicate("evil.com ", 112_000))
      assert has_element?(view, "#flash-error", "Too much text")
    end

    test "pasted text stays out of the logs", %{conn: conn} do
      level = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: level) end)
      {:ok, view, _html} = live(conn, ~p"/")

      log = ExUnit.CaptureLog.capture_log(fn -> search(view, "From: anna@private.example") end)
      assert log =~ "[FILTERED]"
      refute log =~ "From: anna"
    end

    test "finds indicators in running text, and any domain on a line of values", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "The host asked evil[.]com, see foo.zz.\nevil[.]zz, dc01.internal\nevil2.zz")

      assert has_element?(view, "#search-summary", "Found 4 indicators: 4 Domain.")
      assert has_element?(view, "#known-rows tr", "evil[.]com")

      for value <- ~w(evil[.]zz dc01[.]internal evil2[.]zz),
          do: assert(has_element?(view, "#missing-rows tr", value))

      refute has_element?(view, "#missing-rows tr", "foo[.]zz")
    end

    test "shows the whole value of a line, not a part of it", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")

      for paste <- [
            "evil.com.zz\nhttp://evil.zz/a.com",
            "evil[.]com[.]zz\nhxxp://evil[.]zz/a.com"
          ] do
        search(view, paste)
        assert has_element?(view, "#search-summary", "Found 2 indicators: 1 Domain, 1 URL.")
        assert has_element?(view, "#missing-rows tr", "evil[.]com[.]zz")
        assert has_element?(view, "#missing-rows tr", "hxxp://evil[.]zz/a[.]com")
        refute has_element?(view, "#known")
      end

      search(view, "evil.com.zz evil.com")
      assert has_element?(view, "#missing-rows tr", "evil[.]com[.]zz")
      assert has_element?(view, "#known-rows tr", "evil[.]com")
    end

    test "never looks up internal addresses", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "from 10.1.2.3 to 203.0.113.7 and http://192.168.0.1/a")

      for value <- ["10[.]1[.]2[.]3", "203[.]0[.]113[.]7", "hxxp://192[.]168[.]0[.]1/a"],
          do: assert(has_element?(view, "#internal-rows tr", value))

      refute has_element?(view, "#missing")
      refute has_element?(view, "#all-hidden")
    end

    test "keeps what may not be an indicator apart, unless a source reports it", %{conn: conn} do
      [known, labelled, bare] = for c <- ~w(a b c), do: String.duplicate(c, 32)

      Intel.ingest(
        source_fixture(),
        [%{type: :md5, value: known, raw: %{}}],
        DateTime.utc_now()
      )

      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "ran setup.sh\nMD5: #{labelled}\nthen #{known}\nthen #{bare}\nand #{labelled}")

      assert has_element?(view, "details#unsure:not([open]) summary", "2")
      assert has_element?(view, "#known-rows tr", ~r/#{known}.*the text doesn’t call it a hash/s)
      assert has_element?(view, "#known-rows input:not([checked])")
      assert has_element?(view, "#unsure-rows tr", "setup[.]sh")
      assert has_element?(view, "#unsure-rows tr", bare)
      assert has_element?(view, "#missing-rows tr", labelled)
      refute has_element?(view, "#unsure tr", labelled)
      refute has_element?(view, "#missing-rows tr", bare)

      search(view, known)
      assert has_element?(view, "#known-rows tr", known)
      refute has_element?(view, "#unsure")

      search(view, bare)
      assert has_element?(view, "details#unsure[open] tr", bare)
    end

    test "says when a known domain was cut from a longer name", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "see evil.com.zz now")
      assert has_element?(view, "#known-rows tr", "the text may mean a file or a longer name")
      assert has_element?(view, "#known-rows input:not([checked])")
      refute has_element?(view, "#unsure")

      search(view, "see evil.com.zz now, and evil.com")
      assert has_element?(view, "#known-rows tr", "evil[.]com")
      refute has_element?(view, "#known-rows tr", "the text may mean")
      refute has_element?(view, "#unsure")
    end

    test "looks up a network written as one of its hosts, and the host", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8[.]8/24 and 10.1.2.3/8")

      assert has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
      assert has_element?(view, "#missing-rows tr", "8[.]8[.]8[.]0/24")
      assert has_element?(view, "#internal-rows tr", "10[.]0[.]0[.]0/8")
      assert has_element?(view, "#internal-rows tr", "10[.]1[.]2[.]3")
    end

    test "shows the first 1,000 rows of a group, and counts all", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, Enum.map_join(1..1_001, "\n", &"host#{&1}.example.com"))

      assert has_element?(view, "#missing h2", "1001")
      assert has_element?(view, "#missing", "Showing the first 1000 of 1001.")
      assert has_element?(view, "#missing-rows tr:nth-child(1000)")
      refute has_element?(view, "#missing-rows tr:nth-child(1001)")
    end

    defp hosts(range), do: Enum.map_join(range, "\n", &"v#{&1}.example.com")
    defp go(view, part), do: view |> element("#part-#{part}") |> render_click()

    defp go_and_wait(view, part) do
      go(view, part)
      render_async(view, 10_000)
    end

    defp checked(view), do: view |> element("#checked-so-far") |> render() |> text()
    defp text(html), do: html |> LazyHTML.from_fragment() |> LazyHTML.text() |> String.trim()

    test "checks 10,000 different values at once without a word about parts", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, hosts(1..10_000) <> "\n" <> hosts(1..100))

      assert has_element?(view, "#search-summary", "Found 10000 indicators: 10000 Domain.")
      assert has_element?(view, "#save-form button", "Save 10000 values")
      refute has_element?(view, "#parts")
      refute has_element?(view, "#part-only")
    end

    test "checks a longer text part by part", %{conn: conn, scope: scope} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "Seen: evil.com\n#{hosts(1..10_000)}\nand 8.8.8.0/24 evil.com 8.8.8.8 bye")

      assert has_element?(
               view,
               "#search-summary",
               "This text holds 10,003 values. These are values 1 to 10,000. 3 are not checked yet."
             )

      assert checked(view) == "Checked so far: 10,000 of 10,003. Known among them: 1."
      assert has_element?(view, "#part-only")
      assert has_element?(view, "#part-2", "Check the next 3")
      refute has_element?(view, "#part-0")
      assert has_element?(view, "#pasted pre", "Seen: evil[.]com")
      assert has_element?(view, "#missing h2", "9999")
      refute has_element?(view, "#search-filters", "IPv4")

      go_and_wait(view, 2)

      assert has_element?(view, "#search-summary", "These are values 10,001 to 10,003.")
      refute has_element?(view, "#search-summary", "not checked yet")
      assert checked(view) == "Checked so far: 10,003 of 10,003. Known among them: 2."
      assert has_element?(view, "#part-1", "Back to the previous 10,000")
      refute has_element?(view, "#part-3")
      refute has_element?(view, "#known-rows tr", "evil[.]com")

      assert view |> element("#pasted pre") |> render() |> text() ==
               "v10000[.]example[.]com\nand 8[.]8[.]8[.]0/24 evil.com 8[.]8[.]8[.]8 bye"

      save(view, "Part")
      assert saved_values(scope, "Part") == ["8.8.8.0/24", "8.8.8.8", "v10000.example.com"]

      go_and_wait(view, 1)
      assert checked(view) == "Checked so far: 10,003 of 10,003. Known among them: 2."
      refute has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")

      go_and_wait(view, 2)
      assert checked(view) == "Checked so far: 10,003 of 10,003. Known among them: 2."

      search(view, "8.8.8.8")
      refute has_element?(view, "#parts")
    end

    test "counts as known only what was pasted, not what is related to it", %{conn: conn} do
      network = %{type: :ipv4_cidr, value: "45.9.8.0/24", raw: %{}}
      Intel.ingest(source_fixture(%{name: "Nets"}), [network], DateTime.utc_now())
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "evil.com 8.8.8.0/24 45.9.8.7\n#{hosts(1..9_998)}")

      assert has_element?(view, "#known-rows tr", "inside 8[.]8[.]8[.]0/24")
      assert has_element?(view, "#known-rows tr", "contains 45[.]9[.]8[.]7")
      assert checked(view) == "Checked so far: 10,000 of 10,001. Known among them: 1."
    end

    test "puts a value in the part of its first mention, and judges it by its clearest",
         context do
      {:ok, view, _html} = live(context.conn, ~p"/")
      search(view, "see late.com.zz now\n#{hosts(1..10_000)}\nlate.com")

      assert has_element?(view, "#missing-domain-late\\.com input[checked]")
      go_and_wait(view, 2)
      assert has_element?(view, "#missing h2", "1")
      refute has_element?(view, "#missing-domain-late\\.com")
    end

    test "keeps what was unticked in the filters, and ticks what is new in a part", context do
      {:ok, view, _html} = live(context.conn, ~p"/")
      search(view, "evil.com 8.8.8.8\n#{hosts(1..9_998)}\nother.example.com https://evil.com/a")

      view
      |> form("#search-filters")
      |> render_change(%{types: ["Domain"], verdicts: ["suspicious", "missing"]})

      go_and_wait(view, 2)
      assert has_element?(view, "#search-filters input[value=Domain][checked]")
      assert has_element?(view, "#search-filters input[value=URL][checked]")

      go_and_wait(view, 1)
      assert has_element?(view, "#search-filters input[value=Domain][checked]")
      assert has_element?(view, "#search-filters input[value=IPv4]:not([checked])")
      assert has_element?(view, "#search-filters input[value=malicious]:not([checked])")
    end

    test "asks before it leaves ticks that somebody changed and didn't save", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "evil.com\n#{hosts(1..10_000)}")
      refute has_element?(view, "#part-2[data-confirm]")

      tick(view, "#missing-domain-v1\\.example\\.com", false)
      assert has_element?(view, "#part-2[data-confirm]")
      save(view, "Saved")
      refute has_element?(view, "#part-2[data-confirm]")

      tick(view, "#missing-domain-v2\\.example\\.com", false)
      go_and_wait(view, 2)
      refute has_element?(view, "#part-1[data-confirm]")
    end

    test "a part that fails can be tried again, and nothing before it is lost", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "evil.com\n#{hosts(1..9_999)}\n8.8.8.8")
      allow(Extractor.Defang, self(), view.pid)
      stub(Extractor.Defang, :extract, fn _text, _timeout -> {:error, :timeout} end)

      go_and_wait(view, 2)
      assert has_element?(view, "#flash-error", "took too long to read")

      assert has_element?(
               view,
               "#search-summary",
               "Value 10,001 could not be looked up."
             )

      assert checked(view) == "Checked so far: 10,000 of 10,001. Known among them: 1."
      refute has_element?(view, "#search-filters")

      stub(Extractor.Defang, :extract, &call_original(Extractor.Defang, :extract, [&1, &2]))
      assert has_element?(view, "#part-2", "Try this part again")
      go_and_wait(view, 2)
      refute has_element?(view, "#flash-error")
      assert has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
      assert checked(view) == "Checked so far: 10,001 of 10,001. Known among them: 2."
    end

    test "goes only to a part that the page offers", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "evil.com\n#{hosts(1..10_000)}")
      for part <- ["0", "3", "x"], do: render_click(view, "part", %{"part" => part})

      # The second click of two comes while the page looks up.
      go(view, 2)
      render_click(view, "part", %{"part" => "2"})
      render_async(view, 10_000)
      assert has_element?(view, "#search-summary", "This is value 10,001.")
    end

    test "says when reading takes too long or fails", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      allow(Extractor.Defang, self(), view.pid)

      for {reason, message} <- [
            timeout: "took too long to read",
            crashed: "could not be looked up"
          ] do
        stub(Extractor.Defang, :extract, fn
          "8.8.8.8", 5_000 -> {:error, reason}
          text, timeout -> call_original(Extractor.Defang, :extract, [text, timeout])
        end)

        search(view, "8.8.8.8")
        assert has_element?(view, "#flash-error", message)
        refute has_element?(view, "#search-filters")
      end

      search(view, "evil.com")
      refute has_element?(view, "#flash-error")
      assert has_element?(view, "#known-rows tr", "evil[.]com")
    end

    test "a lookup that fails logs nothing of the text", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      allow(Search, self(), view.pid)

      for {fail, logged} <- [
            {fn -> raise DBConnection.ConnectionError, "no database for secret.example.com" end,
             "DBConnection.ConnectionError"},
            {fn -> Repo.query!("SELECT 'secret.example.com'::inet") end,
             "Postgrex.Error, invalid_text_representation"}
          ] do
        stub(Search, :lookup, fn
          [], _now -> %{known: [], covered: [], missing: []}
          _matches, _now -> fail.()
        end)

        log =
          ExUnit.CaptureLog.capture_log(fn ->
            search(view, "private words secret.example.com")
          end)

        assert has_element?(view, "#flash-error", "could not be looked up")
        refute has_element?(view, "#search-filters")
        assert log =~ "Looking up a pasted text raised #{logged}"
        refute log =~ "private words"
        refute log =~ "secret"
      end
    end

    test "a new search stops the one before", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      test = self()
      allow(Extractor.Defang, self(), view.pid)

      stub(Extractor.Defang, :extract, fn
        "8.8.8.8", _timeout ->
          send(test, {:reading, self()})
          Process.sleep(:infinity)

        text, timeout ->
          call_original(Extractor.Defang, :extract, [text, timeout])
      end)

      view |> form("#search-form", search: %{paste: "8.8.8.8"}) |> render_submit()
      assert_receive {:reading, task}
      ref = Process.monitor(task)
      assert has_element?(view, "#search-summary", "Looking up")

      search(view, "evil.com")
      assert_receive {:DOWN, ^ref, :process, ^task, _reason}
      assert has_element?(view, "#known-rows tr", "evil[.]com")
      refute has_element?(view, "#known-rows tr", "8[.]8[.]8[.]8")
    end

    defp looked_up do
      receive do
        {:looked_up, values} -> values ++ looked_up()
      after
        0 -> []
      end
    end

    @tag :property_db
    property "internal addresses are shown as such and never looked up", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      test = self()
      allow(Search, self(), view.pid)

      stub(Search, :lookup, fn matches, now ->
        send(test, {:looked_up, Enum.map(matches, & &1.value)})
        call_original(Search, :lookup, [matches, now])
      end)

      check all class <- member_of(classes() -- [:public]),
                ip <- one_of([ipv4_tuple(class), ipv6_tuple(class)]),
                text <- ip_text(ip),
                # In a sentence, this is more likely code.
                text != "::",
                {:ok, type, value, _tags} = Normalise.classify(text),
                max_runs: runs(:db) do
        search(view, "to #{text} and 1.1.1.1")
        assert looked_up() == ["1.1.1.1"]
        assert has_element?(view, "#internal-rows tr", Defang.defang(type, value))
      end
    end

    test "finds :: on a line of its own, and not in a sentence", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "::")
      assert has_element?(view, "#internal-rows tr", "[:][:]")

      search(view, "see :: now")
      assert has_element?(view, "#search-summary", "No indicator found")
    end

    @tag :property_db
    property "any paste up to 1 MB gives a result or a message", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")

      check all raws <- list_of(map(observable(), &elem(&1, 1)), max_length: 20),
                part <- one_of([paste(raws), string(:utf8, min_length: 1)]),
                size <- frequency([{9, integer(1..10_000)}, {1, constant(1_000_000)}]),
                part != "",
                max_runs: runs(:feed) do
        search(view, String.duplicate(part, max(1, div(size, byte_size(part)))))

        assert has_element?(view, "#search-summary", ~r/Found|No indicator/) or
                 has_element?(view, "#flash-error", "took too long")
      end
    end

    test "leads to the indicator", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8.8")

      {:ok, indicator, _html} =
        view
        |> element("#known-rows a", "8[.]8[.]8[.]8")
        |> render_click()
        |> follow_redirect(conn)

      assert has_element?(indicator, "#indicator-value", "8[.]8[.]8[.]8")
    end
  end
end
