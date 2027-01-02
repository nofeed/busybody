defmodule BusybodyWeb.SourceLiveTest do
  use BusybodyWeb.ConnCase, async: true
  use Oban.Testing, repo: Busybody.Repo

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Ecto.Query, only: [from: 2]
  import Busybody.SourcesFixtures

  import Phoenix.LiveViewTest,
    only: [
      element: 2,
      has_element?: 3,
      has_element?: 2,
      live: 2,
      render_click: 1,
      render_click: 3
    ]

  import PhoenixTest

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.{Blocklists, Intel}
  alias Busybody.Repo
  alias Busybody.Sources
  alias Busybody.Sources.{FetchRun, FetchWorker, Source}

  defp run(source, attrs) do
    Repo.insert!(
      struct!(
        %FetchRun{source_id: source.id, status: :ok, started_at: DateTime.utc_now()},
        attrs
      )
    )
  end

  defp actions, do: Repo.all(from e in Event, order_by: e.id, select: {e.action, e.subject})

  test "needs a signed-in user", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} =
             live(conn, ~p"/sources")
  end

  test "refuses analysts", %{conn: conn} do
    analyst = user_fixture(%{role: :analyst})
    source = source_fixture(%{enabled: true})

    conn = log_in_user(conn, analyst)
    assert {:error, {:redirect, %{to: "/"}}} = live(conn, ~p"/sources")
    assert {:error, {:redirect, %{to: "/"}}} = live(conn, ~p"/sources/new/taxii")
    assert {:error, {:redirect, %{to: "/"}}} = live(conn, ~p"/sources/#{source}/edit")
    assert {:error, {:redirect, %{to: "/"}}} = live(conn, ~p"/sources/#{source}")

    scope = Scope.for_user(analyst)
    assert_raise FunctionClauseError, fn -> Sources.disable(scope, source.id) end
    assert_raise FunctionClauseError, fn -> Sources.run_now(scope, source.id) end
    assert %Source{enabled: true} = Sources.get(source.id)
  end

  describe "an admin" do
    setup :register_and_log_in_user

    test "sees the credit of a Spamhaus list, with its date and copyright", %{conn: conn} do
      Sources.install_presets()
      drop = Repo.get_by!(Source, name: "Spamhaus DROP")
      conn |> visit(~p"/sources/#{drop}") |> assert_has("#credit a", text: "The Spamhaus Project")

      header = ["DROP List 2026/12/18 - (c) 2026 The Spamhaus Project SLU", "<b>bold</b>"]
      drop |> Ecto.Changeset.change(cursor: %{"header" => header}) |> Repo.update!()

      conn
      |> visit(~p"/sources/#{drop}")
      |> assert_has("#credit p", text: "2026/12/18 - (c) 2026 The Spamhaus Project SLU")
      |> assert_has("#credit p", text: "<b>bold</b>")
      |> refute_has("#credit b")

      other = source_fixture(%{config: %{"url" => "https://spamhaus.example/drop.txt"}})
      conn |> visit(~p"/sources/#{other}") |> refute_has("#credit")
    end

    test "sees how each source is doing", %{conn: conn} do
      working = source_fixture(%{name: "Working", enabled: true, interval_minutes: 60})

      unwanted = source_fixture(%{enabled: true})
      run(unwanted, %{rejected: 2, rejections: %{"of an address that is not public" => 2}})

      run(working, %{new: 5, started_at: DateTime.add(DateTime.utc_now(), -1, :day)})
      run(working, %{new: 3})

      limited = source_fixture(%{enabled: true})
      retry_at = DateTime.add(DateTime.utc_now(), 15, :minute)
      run(limited, %{status: :rate_limited, retry_at: retry_at})

      refused = source_fixture(%{enabled: true})
      run(refused, %{status: :failed, error: %{"reason" => "http_status", "detail" => 401}})

      unreachable = source_fixture(%{enabled: true})
      long = String.duplicate("x", 300)
      run(unreachable, %{status: :failed, error: %{"reason" => "unreachable", "detail" => long}})

      no_auth_key = source_fixture(%{connector: "threatfox", enabled: true})
      run(no_auth_key, %{status: :failed, error: %{"reason" => "missing_key"}})

      empty = source_fixture(%{enabled: true, whole_list: true})
      run(empty, %{})

      running = source_fixture(%{enabled: true, interval_minutes: 1_440})
      run(running, %{status: :running})

      # A secret that no current key reads loads as an empty map.
      needs_key = source_fixture(%{enabled: true, secrets: %{}})
      never = source_fixture(%{enabled: true, interval_minutes: 15})
      off = source_fixture(%{enabled: false})

      conn
      |> visit(~p"/sources")
      |> assert_has("#source-#{working.id}", "1 hour")
      |> assert_has("#source-#{working.id} td", "3", exact: true)
      |> refute_has("#source-#{working.id} td", "8", exact: true)
      |> assert_has("#status-#{working.id}", "Working")
      |> assert_has(
        "#status-#{unwanted.id}",
        "Nothing stored. Rejected: 2 of an address that is not public"
      )
      |> assert_has("#status-#{empty.id}", "The last read was empty")
      |> assert_has("#status-#{limited.id}", "Rate limited, retry")
      |> assert_has("#status-#{refused.id}", "Failed: 401, check the credentials")
      |> assert_has(
        "#status-#{unreachable.id}",
        "Failed: unreachable: " <> String.slice(long, 0, 200)
      )
      |> refute_has("#status-#{unreachable.id}", String.slice(long, 0, 201))
      |> assert_has("#status-#{no_auth_key.id}", "Needs an Auth-Key")
      |> assert_has("#status-#{running.id}", "Running")
      |> assert_has("#source-#{running.id}", "1 day")
      |> assert_has("#status-#{needs_key.id}", "Needs key")
      |> assert_has("#status-#{never.id}", "Not run yet")
      |> assert_has("#source-#{never.id}", "15 minutes")
      |> assert_has("#status-#{off.id}", "Disabled")
    end

    test "says that a compressed feed was refused", %{conn: conn} do
      for {reason, text} <- [
            {"compressed_reply", "Failed: the server sent a compressed reply"},
            {"compressed_file", "Failed: compressed files aren't supported"}
          ] do
        source = source_fixture(%{enabled: true})
        run(source, %{status: :failed, error: %{"reason" => reason}})
        conn |> visit(~p"/sources") |> assert_has("#status-#{source.id}", text)
      end
    end

    test "names the exception that ended a fetch", %{conn: conn} do
      source = source_fixture(%{enabled: true})
      run = run(source, %{status: :failed, error: Sources.error({:crashed, "ArgumentError"})})
      text = "an error in busybody itself, ArgumentError"

      conn |> visit(~p"/sources") |> assert_has("#status-#{source.id}", "Failed: " <> text)
      conn |> visit(~p"/sources/#{source}") |> assert_has("#run-#{run.id}", text)
    end

    test "a TAXII source without its credentials needs credentials, not an Auth-Key", %{
      conn: conn
    } do
      source = source_fixture(%{connector: "taxii", enabled: true})
      run(source, %{status: :failed, error: %{"reason" => "missing_key"}})

      conn
      |> visit(~p"/sources")
      |> assert_has("th", "New today (UTC)")
      |> assert_has("#status-#{source.id}", "Needs credentials")
    end

    test "turns a source off and on, and runs it now", %{conn: conn} do
      source = source_fixture(%{name: "Lists", enabled: true})

      session =
        conn
        |> visit(~p"/sources")
        |> click_button("#run-#{source.id}", "Run now")
        |> assert_has("#flash-info", "Fetching now.")

      assert_enqueued(worker: FetchWorker, args: %{source_id: source.id})

      session
      |> click_button("#run-#{source.id}", "Run now")
      |> assert_has("#flash-error", "already queued or running")
      |> click_button("#disable-#{source.id}", "Disable")
      |> assert_has("#status-#{source.id}", "Disabled")
      |> refute_has("#run-#{source.id}")
      |> click_button("#enable-#{source.id}", "Enable")
      |> assert_has("#status-#{source.id}", "Not run yet")

      assert actions() == [
               {"source.run_now", "Lists"},
               {"source.disable", "Lists"},
               {"source.enable", "Lists"}
             ]
    end

    test "shows what abuse.ch says of commercial use before its terms are accepted", %{
      conn: conn
    } do
      blog = "https://abuse.ch/blog/creating-sustainability-for-abuse-ch-and-its-community/"

      for connector <- ["threatfox", "urlhaus", "malware_bazaar"] do
        source = source_fixture(%{connector: connector})

        conn
        |> visit(~p"/sources")
        |> click_button("#terms-#{source.id}", "Accept terms…")
        |> assert_has("#terms-notice", "are sent to a paid version")
        |> assert_has("#terms-notice a[href='#{blog}']")
        |> assert_has("#accept-terms")
      end
    end

    test "accepts the terms of a source before it can be turned on", %{conn: conn} do
      source = source_fixture(%{name: "ThreatFox", connector: "threatfox", enabled: false})

      conn
      |> visit(~p"/sources")
      |> refute_has("#enable-#{source.id}")
      |> click_button("#terms-#{source.id}", "Accept terms…")
      |> assert_has("#terms a[href='https://abuse.ch/terms-of-use/']")
      |> click_button("#cancel-terms", "Cancel")
      |> refute_has("#terms")
      |> click_button("#terms-#{source.id}", "Accept terms…")
      |> click_button("#accept-terms", "I accept the terms")
      |> click_button("#enable-#{source.id}", "Enable")
      |> assert_has("#status-#{source.id}", "Not run yet")

      assert %Source{enabled: true, terms_accepted_at: %DateTime{}} = Sources.get(source.id)

      assert [
               {"source.accept_terms", "ThreatFox"},
               {"source.enable", "ThreatFox"}
             ] = actions()

      assert [%{details: %{"terms" => "https://abuse.ch/terms-of-use/"}} | _] =
               Repo.all(from e in Event, order_by: e.id)
    end

    test "adds a list, which starts turned off", %{conn: conn} do
      conn
      |> visit(~p"/sources")
      |> click_link("Add list")
      |> fill_in("Name", with: "")
      |> fill_in("Address of the list", with: "")
      |> click_button("Save")
      |> assert_has("#source-form", "can't be blank")
      |> assert_has("#source-form", "Address of the list: required")
      |> fill_in("Name", with: "Our list")
      |> fill_in("Confidence (0–100)", with: "70")
      |> fill_in("Address of the list", with: "https://lists.example/ours.txt")
      |> select("Type of indicator", option: "domain")
      |> click_button("Save")
      |> assert_path(~p"/sources")
      |> assert_has("#flash-info", "Our list is saved.")

      assert [%Source{name: "Our list", enabled: false, interval_minutes: 60} = source] =
               Repo.all(Source)

      assert source.config == %{"url" => "https://lists.example/ours.txt", "type" => "domain"}
    end

    test "takes a new list as complete, until told otherwise", %{conn: conn} do
      conn
      |> visit(~p"/sources/new/generic_list")
      |> fill_in("Name", with: "Latest")
      |> fill_in("Confidence (0–100)", with: "70")
      |> fill_in("Address of the list", with: "https://lists.example/latest.txt")
      |> click_button("Save")

      assert %Source{whole_list: true} = source = Repo.get_by!(Source, name: "Latest")

      conn
      |> visit(~p"/sources/#{source}/edit")
      |> uncheck("This list is complete")
      |> click_button("Save")

      assert %Source{whole_list: false} = Sources.get(source.id)
      conn |> visit(~p"/sources/new/taxii") |> refute_has("#whole-list-hint")
    end

    test "sees how many values left a list, and that an empty one lost none", %{conn: conn} do
      source = source_fixture(%{whole_list: true})
      full = run(source, %{new: 1, left: 12})
      empty = run(source, %{})

      conn
      |> visit(~p"/sources/#{source}")
      |> assert_has("#run-#{full.id} dt", "Left the list")
      |> assert_has("#run-#{full.id} dd", "12")
      |> refute_has("#run-#{empty.id} dt", "Left the list")
      |> assert_has("#run-#{empty.id} p", "The list was empty")
    end

    test "withdraws a source for a reason, and restores it", %{conn: conn} do
      source = source_fixture(%{name: "Rubbish", enabled: true})

      session =
        conn
        |> visit(~p"/sources")
        |> click_button("#withdraw-#{source.id}", "Withdraw…")
        |> assert_has("#withdraw", "nothing it ever reported counts any more")

      assert actions() == []

      session =
        session
        |> fill_in("Why? This goes in the audit log.", with: "Sent our own addresses")
        |> click_button("#confirm-withdraw", "Withdraw")
        |> assert_has("#status-#{source.id}", "Withdrawn")
        |> assert_has("#recalculating-#{source.id}")
        |> refute_has("#withdraw")
        |> refute_has("#enable-#{source.id}")
        |> refute_has("#withdraw-#{source.id}")

      assert actions() == [{"source.withdraw", "Rubbish"}]

      session
      |> click_button("#restore-#{source.id}", "Restore…")
      |> click_button("#confirm-restore", "Restore")
      |> assert_has("#status-#{source.id}", "Disabled")
      |> assert_has("#enable-#{source.id}")
    end

    test "says what a withdrawal and a restoring do to the blocklists", context do
      %{conn: conn, scope: scope} = context
      source = source_fixture(%{name: "Rubbish", confidence: 90})
      other = source_fixture(%{confidence: 90})
      {blocklist, _token} = blocklist_fixture(scope, %{name: "Edge"})

      for {source, values} <- [
            {source, ["45.9.8.1", "45.9.8.2", "45.9.8.3", "45.9.8.4"]},
            {other, ["45.9.8.3"]}
          ] do
        entries = for value <- values, do: %{type: :ipv4, value: value, raw: %{}}
        Intel.ingest(source, entries, DateTime.utc_now())
      end

      own = [%{type: :ipv4, value: "45.9.8.4"}]
      :ok = Blocklists.put_entries(scope, blocklist, :include, own)
      compute(blocklist)

      for source <- [other, source_fixture(%{confidence: 90})] do
        entry = %{type: :domain, value: "evil.zz", raw: %{}}
        Intel.ingest(source, [entry], DateTime.utc_now())
      end

      {strict, _token} =
        blocklist_fixture(scope, %{name: "Strict", types: [:ipv4, :domain], min_providers: 2})

      compute(strict)

      session =
        conn
        |> visit(~p"/sources")
        |> click_button("#withdraw-#{source.id}", "Withdraw…")
        |> assert_has("#withdraw-effects li", "Strict: at least 1 of 2 values leave.")
        |> assert_has("#withdraw-effects li", "Edge: at least 2 of 4 values leave.")
        |> refute_has("#withdraw-effects li", "empty")
        |> fill_in("Why? This goes in the audit log.", with: "Wrong")
        |> click_button("#confirm-withdraw", "Withdraw")

      Intel.rescore_source(source.id, DateTime.utc_now())

      session
      |> click_button("#restore-#{source.id}", "Restore…")
      |> assert_has("#restore-effects li", "Strict: about 1 come back. It has 1 now.")
      |> assert_has("#restore-effects li", "Edge: about 2 come back. It has 2 now.")
      |> click_button("#cancel-restore", "Cancel")
      |> refute_has("#restore")
      |> assert_has("#status-#{source.id}", "Withdrawn")
    end

    test "counts for both questions only the providers that the list would count", context do
      %{conn: conn, scope: scope} = context
      now = DateTime.utc_now()
      [source, other, third] = for _ <- 1..3, do: source_fixture(%{confidence: 90})
      gone = source_fixture(%{confidence: 90})

      report = fn source, value, attrs ->
        entry = Map.merge(%{type: :ipv4, value: value, raw: %{}}, attrs)
        Intel.ingest(source, [entry], now)
      end

      for n <- 1..5, do: report.(source, "45.9.8.#{n}", %{})
      report.(other, "45.9.8.1", %{})
      report.(other, "45.9.8.2", %{})
      report.(third, "45.9.8.2", %{partial: true})
      report.(other, "45.9.8.3", %{partial: true})

      report.(other, "45.9.8.4", %{
        last_seen: DateTime.add(now, -2, :day),
        expires_at: DateTime.add(now, -1, :day)
      })

      report.(gone, "45.9.8.5", %{})
      :ok = Sources.withdraw(scope, gone.id, "Wrong", now)

      {blocklist, _token} = blocklist_fixture(scope, %{name: "Strict", min_providers: 2})
      compute(blocklist)

      session =
        conn
        |> visit(~p"/sources")
        |> click_button("#withdraw-#{source.id}", "Withdraw…")
        |> assert_has("#withdraw-effects li", "Strict: at least 2 of 2 values leave.")
        |> fill_in("Why? This goes in the audit log.", with: "Wrong")
        |> click_button("#confirm-withdraw", "Withdraw")

      Intel.rescore_source(source.id, now)

      session
      |> click_button("#restore-#{source.id}", "Restore…")
      |> assert_has("#restore-effects li", "Strict: about 2 come back. It has 0 now.")
    end

    test "accepts a list that shrank, after a question", %{conn: conn} do
      source = source_fixture(%{name: "Short", enabled: true, whole_list: true})
      run = run(source, %{unchanged: 9, shrunk_from: 40, shrunk_to: 9})

      session =
        conn
        |> visit(~p"/sources")
        |> assert_has("#status-#{source.id}", "Shrank: 9 of 40 values")
        |> click_button("#shrunk-#{source.id}", "Accept smaller list…")
        |> assert_has("#shrunk p", "The last read had 9 values, and 40 counted before it.")

      assert actions() == []

      session
      |> click_button("#accept-shrunk", "Accept the smaller list")
      |> assert_has("#status-#{source.id}", "Working")
      |> refute_has("#shrunk")
      |> refute_has("#shrunk-#{source.id}")

      assert actions() == [{"source.accept_shrunk", "Short"}]

      conn
      |> visit(~p"/sources/#{source}")
      |> assert_has("#run-#{run.id} p", "An admin accepted the smaller list.")
    end

    test "does not accept a smaller list that was read again since", %{conn: conn} do
      source = source_fixture(%{enabled: true, whole_list: true})
      run(source, %{unchanged: 9, shrunk_from: 40, shrunk_to: 9})
      {:ok, view, _html} = live(conn, ~p"/sources")
      render_click(view, "accept_shrunk", %{})
      view |> element("#shrunk-#{source.id}") |> render_click()
      run(source, %{unchanged: 40, left: 0})

      view |> element("#accept-shrunk") |> render_click()
      assert has_element?(view, "#flash-error", "changed since")
      render_click(view, "show_shrunk", %{"id" => "#{source.id}"})
      refute has_element?(view, "#shrunk")
      assert actions() == []
    end

    test "says what is wrong with a source", %{conn: conn} do
      conn
      |> visit(~p"/sources")
      |> click_link("Add list")
      |> fill_in("Name", with: String.duplicate("a", 101))
      |> fill_in("Fetch every (minutes)", with: "3000000000")
      |> fill_in("Address of the list", with: "https://lists.example/" <> <<0>>)
      |> click_button("Save")
      |> assert_has("#source-form", "should be at most 100 character(s)")
      |> assert_has("#source-form", "must be less than or equal to 43200")
      |> assert_has("#source-form", "can't be stored")
    end

    test "saves a plain http list only once plain http is allowed", %{conn: conn} do
      conn
      |> visit(~p"/sources/new/generic_list")
      |> assert_has("#allow_http-warning")
      |> refute_has("#source_allow_http[checked]")
      |> fill_in("Name", with: "Our list")
      |> fill_in("Confidence (0–100)", with: "70")
      |> fill_in("Address of the list", with: "http://lists.example/ours.txt")
      |> select("Type of indicator", option: "domain")
      |> click_button("Save")
      |> assert_has("#source-form", "plain http is not allowed for this source")
      |> check("Allow plain http")
      |> click_button("Save")
      |> assert_path(~p"/sources")

      assert [%Source{config: %{"allow_http" => true}} = source] = Repo.all(Source)

      conn
      |> visit(~p"/sources/#{source.id}/edit")
      |> assert_has("#source_allow_http[checked]")
      |> visit(~p"/sources/new/taxii")
      |> refute_has("#source_allow_http")
    end

    test "sets the Auth-Key of an abuse.ch source without ever showing it", %{conn: conn} do
      source = source_fixture(%{name: "URLhaus", connector: "urlhaus"})

      conn
      |> visit(~p"/sources")
      |> click_link("#edit-#{source.id}", "Edit")
      |> fill_in("Auth-Key (not set)", with: "k3y")
      |> click_button("Save")
      |> click_link("#edit-#{source.id}", "Edit")
      |> assert_has("label", "Auth-Key (set)")
      |> refute_has("#source-form input[value='k3y']")

      assert %Source{secrets: %{"auth_key" => "k3y"}} = Sources.get(source.id)
    end

    test "refuses to add a kind that is a preset, and a source that is gone", %{conn: conn} do
      assert {:error, {:live_redirect, %{to: "/sources"}}} =
               live(conn, ~p"/sources/new/threatfox")

      assert {:error, {:live_redirect, %{to: "/sources"}}} = live(conn, ~p"/sources/0/edit")
    end

    test "shows the last 20 runs of a source: what each found, and why one failed", %{conn: conn} do
      source =
        source_fixture(%{
          name: "Feed",
          connector: "taxii",
          config: %{"url" => "https://taxii.example/api1/", "page_limit" => 500}
        })

      start = DateTime.add(DateTime.utc_now(), -1, :day)
      oldest = run(source, %{started_at: start})

      for minutes <- 1..16, do: run(source, %{started_at: DateTime.add(start, minutes, :minute)})

      found =
        run(source, %{
          started_at: DateTime.add(start, 30, :minute),
          new: 7,
          updated: 2,
          unchanged: 40,
          rejected: 3,
          skipped: 4,
          rejections: %{"of an address that is not public" => 2, "of an unknown shape" => 1},
          by_type: %{"indicator" => %{"skipped" => 4}, "malware" => %{"rejected" => 1}}
        })

      failed =
        run(source, %{
          started_at: DateTime.add(start, 40, :minute),
          status: :failed,
          error: %{
            "reason" => "taxii",
            "detail" =>
              "more objects share one added date (2026-12-20T00:00:00Z) than fit in a page. " <>
                "Raise this source's page limit."
          }
        })

      unread =
        run(source, %{
          started_at: DateTime.add(start, 20, :minute),
          status: :failed,
          rejected: 1,
          rejections: %{"whose value is not valid" => 1},
          error: %{"reason" => "no_record_read"}
        })

      unwanted =
        run(source, %{
          started_at: DateTime.add(start, 50, :minute),
          rejected: 2,
          rejections: %{"of an address that is not public" => 2}
        })

      conn
      |> visit(~p"/sources")
      |> click_link("Feed")
      |> assert_path(~p"/sources/#{source}")
      |> assert_has("section", count: 20)
      |> assert_has("#run-#{unwanted.id}", "Done")
      |> assert_has("#run-#{unwanted.id} p", "Nothing was stored")
      |> refute_has("#run-#{found.id} p", "Nothing was stored")
      |> assert_has("#run-#{unread.id} p", "no record could be read")
      |> assert_has("#run-#{unread.id}-rejections li", "whose value is not valid: 1")
      |> refute_has("#run-#{oldest.id}")
      |> assert_has("#run-#{found.id} dd", "7")
      |> assert_has("#run-#{found.id}-rejections li", "of an unknown shape: 1")
      |> assert_has("#run-#{found.id}-rejections li", "of an address that is not public: 2")
      |> assert_has("#run-#{found.id}-types li", "indicator, skipped: 4")
      |> assert_has("#run-#{found.id}-types li", "malware, rejected: 1")
      |> assert_has("#run-#{failed.id}", "Failed")
      |> assert_has("#run-#{failed.id} p", "Raise this source's page limit. Page limit: 500.")
    end

    test "a source that has not run, and one that is gone", %{conn: conn} do
      conn
      |> visit(~p"/sources/#{source_fixture()}")
      |> assert_has("#no-runs")

      assert {:error, {:live_redirect, %{to: "/sources"}}} = live(conn, ~p"/sources/0")
    end

    # Nobody can click these: the buttons are not shown.
    test "refuses what the page does not offer", %{conn: conn} do
      terms = source_fixture(%{connector: "threatfox", enabled: false})
      off = source_fixture(%{enabled: false})
      gone = source_fixture()
      {:ok, view, _html} = live(conn, ~p"/sources")
      Repo.delete!(gone)

      render_click(view, "enable", %{"id" => "#{terms.id}"})
      assert has_element?(view, "#flash-error", "Accept the terms")

      render_click(view, "run_now", %{"id" => "#{off.id}"})
      assert has_element?(view, "#flash-error", "Enable the source first")

      render_click(view, "disable", %{"id" => "#{gone.id}"})
      assert has_element?(view, "#flash-error", "That source is gone")

      render_click(view, "show_terms", %{"id" => "#{off.id}"})
      render_click(view, "accept_terms", %{"id" => "#{off.id}"})
      render_click(view, "accept_terms", %{"id" => "#{terms.id}"})
      assert %Source{terms_accepted_at: nil} = Sources.get(off.id)
      assert %Source{terms_accepted_at: nil} = Sources.get(terms.id)

      assert %Source{enabled: false} = Sources.get(terms.id)
      refute_enqueued(worker: FetchWorker)
      assert actions() == []
    end
  end

  describe "testing a TAXII connection" do
    setup :register_and_log_in_user

    @root %{
      "title" => "One",
      "versions" => ["application/taxii+json;version=2.1"],
      "max_content_length" => 1_000
    }

    defp taxii_source(url) do
      source_fixture(%{name: "Feed", connector: "taxii", config: %{"url" => url}})
    end

    test "lists the collections as text, and saves the one picked", %{conn: conn} do
      title = "<b>One</b>" <> String.duplicate("x", 300)

      serve_paths(%{
        "/taxii2/" => %{"title" => "t", "default" => "/api1/"},
        "/api1/" => @root,
        "/api1/collections/" => %{
          "collections" => [
            %{"id" => "c1", "title" => title, "can_read" => true, "can_write" => false}
          ]
        }
      })

      source = taxii_source("https://taxii.example/taxii2/")

      conn
      |> visit(~p"/sources/#{source}/edit")
      |> click_button("Test connection")
      |> assert_has(
        "#connection-test",
        "The API root that will be used: https://taxii.example/api1/"
      )
      |> assert_has("#connection-test", String.slice(title, 0, 200))
      |> refute_has("#connection-test", String.slice(title, 0, 201))
      |> refute_has("#connection-test b")
      |> click_button("Use this collection")
      |> click_button("Save")
      |> assert_has("#flash-info", "Feed is saved.")

      assert %Source{config: %{"collection_id" => "c1"}} = Sources.get(source.id)
    end

    test "picks one of the API roots a server lists, and tests it", %{conn: conn} do
      serve_paths(%{
        "/taxii2/" => %{"title" => "t", "api_roots" => ["/a/", "https://b.example/"]},
        "/a/" => @root,
        "/a/collections/" => %{"collections" => []}
      })

      conn
      |> visit(~p"/sources/#{taxii_source("https://taxii.example/taxii2/")}/edit")
      |> click_button("Test connection")
      |> assert_has("#connection-test", "lists API roots but names no default")
      |> assert_has("#connection-test div", "https://b.example/")
      |> assert_has(
        "#connection-test div",
        "on another host or port: your credentials will be sent there"
      )
      |> assert_has("#connection-test span", "on another host", count: 1)
      |> click_button("Use https://taxii.example/a/")
      |> assert_has("#connection-test", "It lists no collections.")
      |> assert_has("input[name='source[url]'][value='https://taxii.example/a/']")
    end

    test "says why a connection failed", %{conn: conn} do
      serve_paths(%{"/taxii2/" => %{"title" => "t", "default" => "https://b.example/api1/"}})

      conn
      |> visit(~p"/sources/#{taxii_source("https://taxii.example/taxii2/")}/edit")
      |> click_button("Test connection")
      |> assert_has(
        "#connection-test",
        "default API root is on another host, https://b.example/api1/"
      )
      |> assert_has("#behind-a-proxy", "https://<host>/taxii2/root/")
      |> assert_has("#connection-test", "Your credentials were not sent there.")
      |> fill_in("API root or discovery URL", with: "https://taxii.example/nothing/")
      |> click_button("Test connection")
      |> assert_has(
        "#connection-test",
        "This URL isn't a TAXII 2.1 server: paste the discovery URL (often ending in /taxii2/) " <>
          "or an API root URL."
      )
      |> fill_in("API root or discovery URL", with: "https://metadata.example/api1/")
      |> click_button("Test connection")
      |> assert_has("#connection-test", "Refused: internal address.")
    end

    test "is only for TAXII sources", %{conn: conn} do
      conn
      |> visit(~p"/sources/#{source_fixture()}/edit")
      |> refute_has("#test-connection")
    end
  end
end
