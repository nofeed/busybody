defmodule BusybodyWeb.SourceLiveTest do
  use BusybodyWeb.ConnCase, async: true
  use Oban.Testing, repo: Busybody.Repo

  import Busybody.AccountsFixtures
  import Ecto.Query, only: [from: 2]
  import Busybody.SourcesFixtures
  import Phoenix.LiveViewTest, only: [live: 2, render_click: 3, has_element?: 3]
  import PhoenixTest

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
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

    scope = Scope.for_user(analyst)
    assert_raise FunctionClauseError, fn -> Sources.disable(scope, source.id) end
    assert_raise FunctionClauseError, fn -> Sources.run_now(scope, source.id) end
    assert %Source{enabled: true} = Sources.get(source.id)
  end

  describe "an admin" do
    setup :register_and_log_in_user

    test "sees how each source is doing", %{conn: conn} do
      working = source_fixture(%{name: "Working", enabled: true, interval_minutes: 60})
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

      assert %Source{enabled: false} = Sources.get(terms.id)
      refute_enqueued(worker: FetchWorker)
      assert actions() == []
    end
  end
end
