defmodule BusybodyWeb.BlocklistLiveTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false
  use Oban.Testing, repo: Busybody.Repo
  use Mimic

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.SourcesFixtures
  import Phoenix.LiveViewTest

  alias Busybody.{Allowlist, Blocklists, Extractor, Intel}

  test "every page needs a signed-in user", %{conn: conn} do
    {blocklist, _token} = blocklist_fixture(user_scope_fixture())

    for path <- [
          ~p"/blocklists",
          ~p"/blocklists/new",
          ~p"/blocklists/#{blocklist}",
          ~p"/blocklists/#{blocklist}/edit"
        ],
        do: assert({:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, path))
  end

  describe "signed in" do
    setup :register_and_log_in_user

    setup do
      entries = [
        %{type: :ipv4, value: "8.8.8.8", raw: %{}},
        %{type: :ipv4, value: "9.9.9.9", raw: %{}, confidence: 40}
      ]

      Intel.ingest(source_fixture(%{confidence: 90}), entries, DateTime.utc_now())
      :ok
    end

    test "lists blocklists with their filter, size and last client", %{conn: conn, scope: scope} do
      {:ok, view, _html} = live(conn, ~p"/blocklists")
      assert has_element?(view, "#no-blocklists")

      {blocklist, _token} = blocklist_fixture(scope, %{slug: "fw"})
      Blocklists.record_pull(blocklist, "FortiGate/7.4", "8.8.4.4", DateTime.utc_now())

      {:ok, view, _html} = live(conn, ~p"/blocklists")
      row = "#blocklist-#{blocklist.id}"
      assert has_element?(view, row, "IPv4, IPv6, CIDR · malicious · score 70+")
      assert has_element?(view, "#{row} td", ~r/^\s*1\s*$/)
      assert has_element?(view, row, "FortiGate")
      assert has_element?(view, "#{row} [data-copy$='/feeds/fw.txt']")
    end

    test "still shows the last pull after 100 days", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      long_ago = DateTime.add(DateTime.utc_now(), -100, :day)
      Blocklists.record_pull(blocklist, "FortiGate/7.4", "8.8.4.4", long_ago)
      assert :ok = perform_job(Blocklists.PruneWorker, %{})

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert has_element?(view, "#pulls li", "FortiGate/7.4")
      refute render(view) =~ "Nobody yet"
    end

    test "makes a blocklist and shows its token once", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/blocklists/new")

      view
      |> form("#blocklist-form", blocklist: %{name: "Firewall · Más alta", labels: "a, b"})
      |> render_submit()

      "/blocklists/" <> id = path = assert_patch(view)
      assert has_element?(view, "#count", "0")

      [url] =
        view
        |> element("#token-url")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.text()
        |> List.wrap()

      %{path: "/feeds/firewall-mas-alta.txt" = feed, query: query} = URI.parse(String.trim(url))
      assert %{success: 1} = Oban.drain_queue(queue: :default)
      assert build_conn() |> get("#{feed}?#{query}") |> response(200) == ""

      {:ok, view, _html} = live(conn, path)
      refute has_element?(view, "#new-token")
      assert id =~ ~r/^\d+$/
    end

    test "says what is wrong with the filter", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/blocklists/new")

      view
      |> form("#blocklist-form")
      |> render_submit(blocklist: %{name: "A", types: [""], min_score: "101"})

      assert has_element?(view, "#blocklist-form fieldset", "choose at least one")
      assert has_element?(view, "#blocklist-form", "must be less than or equal to 100")

      view |> form("#blocklist-form") |> render_submit(blocklist: %{name: "A" <> <<0>>})
      assert has_element?(view, "#blocklist-form", "can't be stored")
    end

    test "makes a list without a filter, for values added by hand", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/blocklists/new")

      view
      |> form("#blocklist-form")
      |> render_submit(blocklist: %{name: "By hand", types: [""], verdicts: [""]})

      assert_patch(view)
      assert has_element?(view, "header", "Only the values you add")
      assert has_element?(view, "#count", "0")

      add = &(view |> form("#entry-form", entry: %{text: &1, kind: "include"}) |> render_submit())
      add.("8.8.8.8")
      assert has_element?(view, "#count", "1")

      add.("45.0.0.0/8")
      assert has_element?(view, "#flash-error", "45[.]0[.]0[.]0/8 is too large to block")
      assert has_element?(view, "#count", "1")
    end

    test "starts from a search", %{conn: conn} do
      {:ok, search, _html} = live(conn, ~p"/")

      search
      |> form("#search-form", search: %{paste: "8.8.8.8 9.9.9.9 other.com"})
      |> render_submit()

      render_async(search, 5_000)

      {:ok, view, _html} =
        search |> element("#save-as-blocklist") |> render_click() |> follow_redirect(conn)

      assert has_element?(view, "input[value=suspicious][checked]")
      assert has_element?(view, "input[value=domain][checked]")
      refute has_element?(view, "input[value=ipv6][checked]")

      view |> form("#blocklist-form", blocklist: %{name: "Both"}) |> render_submit()
      assert has_element?(view, "#count", "2")
    end

    test "changes the filter", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert has_element?(view, "#count", "1")

      view |> element("#edit") |> render_click()

      view
      |> form("#blocklist-form",
        blocklist: %{verdicts: ["malicious", "suspicious"], min_score: 30}
      )
      |> render_submit()

      assert has_element?(view, "#count", "2")
    end

    test "adds and removes manual entries", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      add = &(view |> form("#entry-form", entry: %{text: &1, kind: &2}) |> render_submit())

      add.("8.8.8[.]8", "exclude")
      assert has_element?(view, "#entries tr", "8[.]8[.]8[.]8")
      assert has_element?(view, ~s(#entries button[data-copy="8.8.8.8"]))
      assert has_element?(view, "#count", "0")

      add.("192.168.1.1", "include")
      assert has_element?(view, "#flash-error", "192[.]168[.]1[.]1 is private")

      add.("1.2.3[.]4/24", "include")

      assert has_element?(
               view,
               "#flash-error",
               "1[.]2[.]3[.]4/24 is one host in 1[.]2[.]3[.]0/24. Enter 1[.]2[.]3[.]4 or 1[.]2[.]3[.]0/24."
             )

      add.("hello", "include")
      assert has_element?(view, "#flash-error", "No indicator found")

      view |> element("#entries button", "Remove") |> render_click()
      refute has_element?(view, "#entries")
      assert has_element?(view, "#count", "1")
    end

    test "refuses too much text, stops reading after a time, and works afterwards",
         %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      add = &(view |> form("#entry-form", entry: %{text: &1}) |> render_submit())

      add.(String.duplicate("a.b ", 250_001))
      assert has_element?(view, "#flash-error", "Too much text at once")

      allow(Extractor, self(), view.pid)
      Extractor |> stub(:timeout, fn -> 5_000 end) |> expect(:timeout, fn -> 10 end)
      add.(String.duplicate("a.b ", 250_000))
      assert has_element?(view, "#flash-error", "took too long to read")

      add.("8.8.8.8")
      refute has_element?(view, "#flash-error")
      assert has_element?(view, "#entries tr", "8[.]8[.]8[.]8")
    end

    test "pasted lists stay out of the logs", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, blocklist_view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      {:ok, allowlist_view, _html} = live(conn, ~p"/allowlist")
      level = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: level) end)

      for {view, form, entry} <- [
            {blocklist_view, "#entry-form", %{text: "private words"}},
            {allowlist_view, "#allowlist-form", %{text: "private words", name: "Ours"}}
          ] do
        log =
          ExUnit.CaptureLog.capture_log(fn ->
            view |> form(form, entry: entry) |> render_submit()
          end)

        assert log =~ "[FILTERED]"
        refute log =~ "private words"
      end
    end

    test "marks the includes that are not served, first", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      put = &Blocklists.put_entries(scope, blocklist, :include, Extractor.extract(&1))
      assert put.(Enum.map_join(1..1_001, " ", &"a#{&1}.example")) == :ok
      assert put.("z.example") == :ok

      :ok =
        Allowlist.add(user_scope_fixture(), Extractor.extract("z.example"), "Ours")

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert has_element?(view, "#entries tr:first-child", "z[.]example is never blocked")
      assert has_element?(view, "#entries tr", "a1[.]example")
      refute has_element?(view, "#entries tr:nth-child(2)", "Not served")
      assert has_element?(view, "#entries-cut", "Showing the first 1000 of 1002.")
    end

    test "makes a new token, and deletes", %{conn: conn, scope: scope} do
      {blocklist, token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")

      view |> element("#rotate-token") |> render_click()
      assert has_element?(view, "#token-url")
      assert Blocklists.authenticate(blocklist.slug, token) == {:error, :unauthorized}

      view |> element("#delete") |> render_click()
      assert_redirect(view, ~p"/blocklists")
      assert Blocklists.list(scope) == []
    end

    test "survives somebody else deleting the blocklist", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      Blocklists.delete(scope, blocklist)

      view |> element("#rotate-token") |> render_click()
      assert %{"error" => "Somebody else" <> _} = assert_redirect(view, ~p"/blocklists")
    end
  end
end
