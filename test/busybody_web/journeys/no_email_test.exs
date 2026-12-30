defmodule BusybodyWeb.Journeys.NoEmailTest do
  # Not async: it turns email off, and captures the log.
  use BusybodyWeb.ConnCase, async: false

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
end
