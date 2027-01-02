defmodule BusybodyWeb.Journeys.BrowserTest do
  # Not async: the server and the page's own processes share the connection of the test.
  use PhoenixTest.Playwright.Case, async: false
  use BusybodyWeb, :verified_routes

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import BusybodyWeb.Journeys
  import ExUnit.CaptureLog

  alias Busybody.Accounts.Scope
  alias Busybody.Repo
  alias BusybodyWeb.FirstAdmin
  alias PlaywrightEx.{Page, Route}

  @moduletag :chromium
  @new_password "a new long password"
  @search_page "What do we know about this?"

  test "what is typed on the sign-in page before it connects stays", %{conn: conn} do
    user = set_password(user_fixture(%{role: :analyst}))
    test = self()

    conn
    |> unwrap(fn %{page_id: page} ->
      {:ok, _} =
        Page.route(
          page,
          "**/assets/js/app.js*",
          fn route, _request ->
            send(test, {:script, self()})
            receive do: (:go_on -> {:ok, _} = Route.continue(route))
          end,
          timeout: timeout()
        )
    end)
    |> visit(~p"/users/log-in", wait_until: "commit")
    |> type("#login_form_password input[type=email]", user.email)
    |> type("#login_form_password input[type=password]", valid_user_password())
    |> refute_has(".phx-connected")
    |> tap(fn _conn ->
      assert_receive {:script, script}
      send(script, :go_on)
    end)
    |> assert_has(".phx-connected")
    |> click_button("Log in only this time")
    |> assert_has("h1", text: @search_page)
  end

  test "the first admin sets up two-step sign-in and a first password", %{conn: conn} do
    log = capture_log(fn -> FirstAdmin.log_link("boss@example.com") end)

    conn
    |> visit(link(log))
    |> click_button("Confirm and log in only this time")
    |> assert_path(~p"/users/two-step/setup")
    |> turn_on_two_step()
    |> click_link("I have saved them")
    |> click_link("Set a password")
    |> assert_path(~p"/users/settings")
    |> save_password(@new_password)
    |> assert_has("#flash-info", text: "Password updated successfully!")
    |> click_link("Log out")
    |> assert_has("#flash-info", text: "Logged out successfully.")
    |> enter_password("boss@example.com", @new_password)
    |> assert_path(~p"/users/two-step")
  end

  test "an admin changes their password, and needs it and a code from then on", %{conn: conn} do
    admin = set_password(user_fixture())

    conn
    |> sign_in(admin)
    |> assert_has("h1", text: @search_page)
    |> save_password(@new_password)
    |> assert_has("#flash-info", text: "Password updated successfully!")
    |> click_link("Log out")
    |> enter_password(admin.email, valid_user_password())
    |> assert_has("#flash-error", text: "Invalid email or password")
    |> enter_password(admin.email, @new_password)
    |> assert_path(~p"/users/two-step")
    |> enter_code(code(wait_for_next_code(admin.email)))
    |> assert_has("h1", text: @search_page)
  end

  @tag browser_context_opts: [permissions: ["clipboard-read", "clipboard-write"]]
  test "the Copy button copies the address of a new blocklist", %{conn: conn} do
    session =
      conn
      |> sign_in(set_password(user_fixture(%{role: :analyst})))
      |> click_link("Blocklists")
      |> click_link("New blocklist")
      |> fill_in("Name", with: "Edge")
      |> click_button("Save")
      |> click("#copy-token-url")
      |> assert_has("#copy-token-url", text: "Copied")

    address = shown_address(session)
    assert address =~ ~r"^http://.+token="
    evaluate(session, "navigator.clipboard.readText()", &assert(&1 == address))
  end

  test "a blocklist is deleted only after a yes", %{conn: conn} do
    admin = set_password(user_fixture())
    {blocklist, _token} = blocklist_fixture(Scope.for_user(admin), %{name: "Edge"})
    question = "Delete this blocklist? Firewalls that use it will stop getting it."

    answer = fn session, answer ->
      with_dialog(session, fn %{message: ^question} -> answer end, &click_button(&1, "Delete"))
    end

    session =
      conn
      |> sign_in(admin)
      |> click_link("Blocklists")
      |> click_link("Edge")
      |> answer.(:dismiss)
      |> assert_has("h1", text: "Edge")

    assert Repo.reload(blocklist)

    session |> answer.(:accept) |> assert_path(~p"/blocklists") |> refute_has("a", text: "Edge")
    refute Repo.reload(blocklist)
  end
end
