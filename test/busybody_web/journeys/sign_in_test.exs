defmodule BusybodyWeb.Journeys.SignInTest do
  # Not async: another test that captures the log would find the link of the first admin in it.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import ExUnit.CaptureLog
  import PhoenixTest

  alias BusybodyWeb.FirstAdmin

  @search_page "What do we know about this?"

  test "a password, then a code, and out again", %{conn: conn} do
    admin = set_password(user_fixture())

    conn
    |> visit(~p"/sources")
    |> assert_path(~p"/users/log-in")
    |> enter_password(admin.email, "not the password")
    |> assert_path(~p"/users/log-in")
    |> assert_has("#flash-error", text: "Invalid email or password")
    |> enter_password(admin.email, valid_user_password())
    |> assert_path(~p"/users/two-step")
    |> enter_code("not a code")
    |> assert_path(~p"/users/two-step")
    |> assert_has("#flash-error", text: "That code is not right.")
    |> enter_code(code(admin))
    |> assert_path(~p"/sources")
    |> click_link("Search")
    |> assert_has("h1", text: @search_page)
    |> click_link("Log out")
    |> assert_path(~p"/users/log-in")
    |> visit(~p"/sources")
    |> assert_path(~p"/users/log-in")
    |> assert_has("#flash-error", text: "You must log in")
  end

  test "a link from an email, which works once", %{conn: conn} do
    analyst = user_fixture(%{role: :analyst})
    # The fixture signs in with a link of its own.
    assert_receive {:email, _fixture}

    {session, link} = conn |> visit(~p"/users/log-in") |> ask_for_link(analyst.email)

    session
    |> visit(link)
    |> assert_has("h1", text: "Welcome #{analyst.email}")
    |> click_button("Log me in only this time")
    |> assert_path(~p"/")
    |> assert_has("h1", text: @search_page)
    |> click_link("Log out")
    |> visit(link)
    |> assert_path(~p"/users/log-in")
    |> assert_has("#flash-error", text: "Magic link is invalid or it has expired.")
  end

  test "the first admin sets up two-step sign-in, and gets back in with a backup code", %{
    conn: conn
  } do
    log = capture_log(fn -> FirstAdmin.log_link("boss@example.com") end)

    setup =
      conn
      |> visit(link(log))
      |> click_button("Confirm and log in only this time")
      |> assert_path(~p"/users/two-step/setup")
      |> visit(~p"/")
      |> assert_path(~p"/users/two-step/setup")

    done =
      setup
      |> fill_in("Then enter the 6 digits it shows", with: "not a code")
      |> click_button("Turn on")
      |> assert_has("#flash-error", text: "That code is not right.")
      |> fill_in("Then enter the 6 digits it shows",
        with: NimbleTOTP.verification_code(two_step_secret(setup))
      )
      |> click_button("Turn on")
      |> assert_has("#backup-codes li", count: 10)

    [backup | _others] = texts(done, "#backup-codes li")

    {session, link} =
      done
      |> click_link("I have saved them")
      |> assert_has("h1", text: @search_page)
      |> click_link("Log out")
      |> visit(~p"/users/log-in")
      |> ask_for_link("boss@example.com")

    session
    |> visit(link)
    |> click_button("Log me in only this time")
    |> assert_path(~p"/users/two-step")
    |> enter_code(backup)
    |> assert_path(~p"/")
    |> assert_has("h1", text: @search_page)
  end
end
