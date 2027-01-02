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
  alias Busybody.Blocklists.{Blocklist, Versions}
  alias Busybody.Repo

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

    # As a person does it: the button waits for the number of values.
    defp save(view, attrs) do
      form = form(view, "#blocklist-form")
      render_change(form, blocklist: attrs)
      render_async(view, 5_000)
      assert has_element?(view, "#selected", "This filter selects")
      render_submit(form, blocklist: attrs)
    end

    defp hold(blocklist) do
      compute(blocklist)
      changed_before(61)
      report_many()
      compute(blocklist)
    end

    defp report_many do
      entries = for n <- 1..150, do: %{type: :ipv4, value: "45.1.1.#{n}", raw: %{}}
      Intel.ingest(source_fixture(%{confidence: 90}), entries, DateTime.utc_now())
    end

    # Once the waiting job has computed the list.
    defp size(view) do
      Oban.drain_queue(queue: :default)
      send(view.pid, :refresh)
      view |> element("#count") |> render() |> LazyHTML.from_fragment() |> LazyHTML.text()
    end

    test "lists blocklists with their filter, size and last client", %{conn: conn, scope: scope} do
      {:ok, view, _html} = live(conn, ~p"/blocklists")
      assert has_element?(view, "#no-blocklists")

      {blocklist, _token} = blocklist_fixture(scope, %{slug: "fw"})
      Blocklists.record_pull(blocklist, "FortiGate/7.4", "8.8.4.4", DateTime.utc_now())
      compute(blocklist)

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

      save(view, %{name: "Firewall · Más alta", labels: "a, b"})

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

    test "asks for 1 to 10 providers", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")

      save(view, %{min_providers: "11"})
      assert has_element?(view, "#blocklist-form", "must be less than or equal to 10")
      save(view, %{min_providers: "0"})
      assert has_element?(view, "#blocklist-form", "must be greater than 0")

      save(view, %{min_providers: "10"})
      assert_patch(view, ~p"/blocklists/#{blocklist}")
      assert Repo.reload!(blocklist).min_providers == 10
    end

    test "makes a list without a filter, for values added by hand", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/blocklists/new")

      save(view, %{name: "By hand", types: [""], verdicts: [""]})

      assert_patch(view)
      assert has_element?(view, "header", "Only the values you add")
      assert has_element?(view, "#count", "0")

      add = &(view |> form("#entry-form", entry: %{text: &1, kind: "include"}) |> render_submit())
      add.("8.8.8.8")
      assert size(view) == "1"

      add.("45.0.0.0/8")
      assert has_element?(view, "#flash-error", "45[.]0[.]0[.]0/8 is too large to block")
      assert size(view) == "1"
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

      save(view, %{name: "Both"})
      assert size(view) == "2"
    end

    test "changes the filter", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert size(view) == "1"
      refute has_element?(view, "#calculating")

      view |> element("#edit") |> render_click()

      save(view, %{verdicts: ["malicious", "suspicious"], min_score: 30})

      assert size(view) == "2"
    end

    test "asks for two providers, and says how many values that keeps off", context do
      %{conn: conn, scope: scope} = context
      both = [%{type: :ipv4, value: "8.8.4.4", raw: %{}}]

      for _ <- 1..2,
          do: Intel.ingest(source_fixture(%{confidence: 90}), both, DateTime.utc_now())

      {blocklist, _token} = blocklist_fixture(scope)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      render_async(view, 5_000)
      assert has_element?(view, "#by-providers", "2 values with 1 provider, and 1 with 2.")

      view |> form("#blocklist-form") |> render_change(blocklist: %{min_providers: "2"})
      render_async(view, 5_000)
      assert has_element?(view, "#selected", "This filter selects 1 value now.")

      save(view, %{min_providers: "2"})
      assert_patch(view, ~p"/blocklists/#{blocklist}")
      assert size(view) =~ "1"
      render_async(view, 5_000)

      assert has_element?(
               view,
               "#kept-off",
               "1 value kept off: fewer than 2 providers report it."
             )

      {:ok, view, _html} = live(conn, ~p"/blocklists")
      assert has_element?(view, "#blocklist-#{blocklist.id}", "score 70+ · 2+ providers")
    end

    test "works without the numbers by provider when counting them fails", context do
      %{conn: conn, scope: scope} = context
      {blocklist, _token} = blocklist_fixture(scope, %{min_providers: 2})
      stub(Blocklists, :count_by_providers, fn _blocklist, _now -> exit(:timeout) end)
      stub(Blocklists, :count_kept_off, fn _blocklist, _now -> exit(:timeout) end)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      save(view, %{name: "Other"})
      assert_patch(view, ~p"/blocklists/#{blocklist}")
      size(view)
      render_async(view, 5_000)
      assert has_element?(view, "h1", "Other")
      refute has_element?(view, "#kept-off")
    end

    test "adds and removes manual entries", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      add = &(view |> form("#entry-form", entry: %{text: &1, kind: &2}) |> render_submit())

      add.("8.8.8[.]8", "exclude")
      assert has_element?(view, "#entries tr", "8[.]8[.]8[.]8")
      assert has_element?(view, ~s(#entries button[data-copy="8.8.8.8"]))
      assert size(view) == "0"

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
      assert size(view) == "1"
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

    test "shows a held change, and applies it when an admin accepts", context do
      %{conn: conn, scope: scope} = context
      {blocklist, _token} = blocklist_fixture(scope)
      compute(blocklist)
      changed_before(61)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      refute has_element?(view, "#held")

      entries = for n <- 1..150, do: %{type: :ipv4, value: "45.1.1.#{n}", raw: %{}}
      Intel.ingest(source_fixture(%{name: "Burst", confidence: 90}), entries, DateTime.utc_now())
      compute(blocklist)

      {:ok, index, _html} = live(conn, ~p"/blocklists")
      assert has_element?(index, "#held-#{blocklist.id}", "Change to 151 held since")

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      render_async(view, 5_000)
      assert has_element?(view, "#held-preview", "150 values added, 0 removed, and 151 values")
      assert has_element?(view, "#held-sources li", "Burst: 150 of the added values")
      assert has_element?(view, "#held-added summary", "the first 100 of 150")
      refute has_element?(view, "#held-removed")

      view |> form("#accept-form", accept: %{reason: " "}) |> render_submit()
      assert has_element?(view, "#flash-error", "write a reason")
      render_async(view, 5_000)

      view |> form("#accept-form", accept: %{reason: "A new feed"}) |> render_submit()
      assert has_element?(view, "#calculating")
      assert size(view) == "151"
      refute has_element?(view, "#held")
    end

    test "says that an acceptance was not applied, and why", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      hold(blocklist)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      render_async(view, 5_000)
      refute has_element?(view, "#held-void")

      other = [%{type: :ipv4, value: "45.1.2.1", raw: %{}}]
      Intel.ingest(source_fixture(%{confidence: 90}), other, DateTime.utc_now())

      view |> form("#accept-form", accept: %{reason: "A new feed"}) |> render_submit()
      assert size(view) == "1"
      render_async(view, 5_000)
      assert has_element?(view, "#held-void", "other values would have been added")
      refute has_element?(view, "#held-expected")
      assert has_element?(view, "#held-preview", "151 values added")

      view |> form("#accept-form", accept: %{reason: "Checked again"}) |> render_submit()
      assert size(view) == "152"
      refute has_element?(view, "#held")
    end

    test "keeps a held change held when its form is saved", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      refute has_element?(view, "#form-held")

      hold(blocklist)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      assert has_element?(view, "#form-held", "is held")

      save(view, %{max_growth: 1_000, max_added: 1_000_000})
      assert size(view) == "1"
      assert has_element?(view, "#held")
      refute has_element?(view, "#held-expected")
    end

    test "holds what waited before an edit, and says so", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      compute(blocklist)
      changed_before(61)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      render_async(view, 5_000)
      refute has_element?(view, "#waiting")

      report_many()
      Versions.enqueue(:fetch)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      render_async(view, 5_000)

      assert has_element?(
               view,
               "#waiting",
               "Waiting from before your edit: 150 values, which would be held."
             )

      save(view, %{name: "Renamed"})

      assert has_element?(
               view,
               "#flash-info",
               "A change of 150 values was waiting on this list from before your edit. It is held. " <>
                 "Your filter is saved."
             )

      assert has_element?(view, "header", "Renamed")
      assert size(view) == "1"
      assert has_element?(view, "#held")
    end

    test "lists the last 20 changes, and opens the values of one", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      refute has_element?(view, "#changes")

      report_many()
      Versions.enqueue(:fetch)
      size(view)

      for n <- 1..20 do
        :ok =
          Blocklists.put_entries(scope, blocklist, :include, [%{type: :ipv4, value: "9.9.1.#{n}"}])

        compute(blocklist)
      end

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      refute has_element?(view, "#change-1")

      assert has_element?(
               view,
               "#changes li:first-child",
               "1 added, 0 removed, 171 values after it"
             )

      assert has_element?(view, "#changes li:last-child", "Somebody edited the list")

      open = fn number ->
        view |> element("#change-#{number} [aria-expanded]") |> render_click()
      end

      open.(21)
      assert has_element?(view, "#change-21 #change-added", "9[.]1[.]20")
      refute has_element?(view, "#change-removed")

      open.(2)
      assert has_element?(view, "#change-2 #change-added", "9[.]1[.]1")
      refute has_element?(view, "#change-21 #change-added")

      open.(2)
      refute has_element?(view, "#change-added")

      render_click(view, "open_change", %{"number" => "1"})
      refute has_element?(view, "#change-added")
    end

    test "shows the first 100 values of a large change", %{conn: conn, scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      report_many()
      Versions.enqueue(:fetch)
      Oban.drain_queue(queue: :default)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert has_element?(view, "#change-1", "A source was read")
      view |> element("#change-1 [aria-expanded]") |> render_click()
      assert has_element?(view, "#change-added summary", "Added: the first 100 of 151")
    end

    test "lets only an admin change the limits", %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      analyst = user_scope_fixture(user_fixture(%{role: :analyst}))

      {:ok, view, _html} =
        build_conn() |> log_in_user(analyst.user) |> live(~p"/blocklists/#{blocklist}/edit")

      assert has_element?(view, "fieldset[disabled] #blocklist_max_added")

      save(view, %{name: "Renamed"})
      assert %{name: "Renamed", max_added: 10_000} = Blocklists.get!(scope, blocklist.id)
    end

    test "sets the limits for a day, which follow those for an hour when empty", context do
      %{conn: conn, scope: scope} = context
      {blocklist, _token} = blocklist_fixture(scope)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      save(view, %{day_growth: 80, day_added: 500})
      saved = Blocklists.get!(scope, blocklist.id)
      assert Blocklist.day_limits(saved) == %{growth: 80, shrinking: 50, added: 500}

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}/edit")
      save(view, %{day_growth: "", day_added: "", max_growth: 30})
      saved = Blocklists.get!(scope, blocklist.id)
      assert Blocklist.day_limits(saved) == %{growth: 60, shrinking: 50, added: 20_000}
    end

    test "lets only an admin accept a held change", %{scope: scope} do
      {blocklist, _token} = blocklist_fixture(scope)
      hold(blocklist)

      analyst = user_scope_fixture(user_fixture(%{role: :analyst}))

      {:ok, view, _html} =
        build_conn() |> log_in_user(analyst.user) |> live(~p"/blocklists/#{blocklist}")

      render_async(view, 5_000)
      assert has_element?(view, "#held-preview", "An admin can accept it.")
      refute has_element?(view, "#accept-form")

      assert_raise FunctionClauseError, fn ->
        Blocklists.accept(analyst, blocklist, %{at: DateTime.utc_now(), size: 1}, "Mine")
      end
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
