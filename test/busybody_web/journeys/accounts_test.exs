defmodule BusybodyWeb.Journeys.AccountsTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import PhoenixTest

  defp click_in_row(admin_session, user, button) do
    admin_session
    |> click_link("Users")
    |> within("#user-#{user.id}", &click_button(&1, button))
  end

  # What a browser does with an open page whose session ends: it connects again.
  defp assert_disconnected(session) do
    assert_receive %{event: "disconnect", topic: topic}
    assert topic == get_session(session.conn, :live_socket_id)
    visit(session, session.current_path)
  end

  defp open_page(session, link) do
    session = click_link(session, link)
    BusybodyWeb.Endpoint.subscribe(get_session(session.conn, :live_socket_id))
    session
  end

  test "an admin whose two-step sign-in is reset signs in and sets it up again", %{conn: conn} do
    [admin, other] = for _ <- 1..2, do: set_password(user_fixture())
    open = conn |> sign_in(other) |> open_page("Sources")

    conn |> sign_in(admin) |> click_in_row(other, "Reset two-step")

    open
    |> assert_disconnected()
    |> assert_path(~p"/users/log-in")
    |> enter_password(other.email, valid_user_password())
    |> assert_path(~p"/users/two-step/setup")
    |> turn_on_two_step()
    |> click_link("I have saved them")
    |> assert_path(~p"/")
  end
end
