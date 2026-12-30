defmodule BusybodyWeb.Journeys.NoEmailTest do
  # Not async: it turns email off, and captures the log.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import ExUnit.{CaptureIO, CaptureLog}
  import PhoenixTest

  alias Busybody.Release
  alias BusybodyWeb.FirstAdmin

  setup :turn_email_off

  test "the only admin takes too long to set up two-step sign-in, and gets in from the server", %{
    conn: conn
  } do
    log = capture_log(fn -> FirstAdmin.log_link("boss@example.com") end)
    setup = conn |> visit(link(log)) |> click_button("Confirm and log in only this time")
    signed_in_minutes_ago(11)

    locked_out =
      setup
      |> visit(~p"/users/two-step/setup")
      |> assert_path(~p"/users/log-in")
      |> assert_has("#no-email",
        text: "If you are the only admin, see “Locked out” in the README."
      )

    assert File.read!("README.md") =~ "\n## Locked out\n"
    output = capture_io(fn -> Release.sign_in_link("boss@example.com") end)

    locked_out
    |> visit(link(output))
    |> click_button("Log in")
    |> assert_path(~p"/users/two-step/setup")
    |> turn_on_two_step()
    |> click_link("I have saved them")
    |> save_password("a new long password")
    |> assert_has("#flash-info", text: "Password updated successfully!")
    |> click_link("Log out")
    |> visit(~p"/users/log-in")
    |> enter_password("boss@example.com", "a new long password")
    |> assert_path(~p"/users/two-step")
  end

  test "an admin whose two-step sign-in is reset from the server signs in and sets it up again",
       %{conn: conn} do
    admin = set_password(user_fixture())
    open = conn |> sign_in(admin) |> open_page("Users")

    assert capture_io(fn -> Release.reset_two_step(admin.email) end) =~ "signed out"

    assert %{success: 1} = Oban.drain_queue(queue: :default)

    open
    |> assert_disconnected()
    |> assert_path(~p"/users/log-in")
    |> enter_password(admin.email, valid_user_password())
    |> assert_path(~p"/users/two-step/setup")
    |> turn_on_two_step()
    |> click_link("I have saved them")
    |> assert_path(~p"/")
  end
end
