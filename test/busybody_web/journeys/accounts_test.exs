defmodule BusybodyWeb.Journeys.AccountsTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import PhoenixTest

  @new_password "a new long password"

  # The deadline is in the session, so the open page gets the cookie of an older one.
  defp leave_code_page_open(session, seconds) do
    pending = session.conn |> get_session(:two_step) |> Map.update!("until", &(&1 - seconds))

    older =
      session.conn |> recycle() |> init_test_session(two_step: pending) |> get(~p"/users/log-in")

    put_in(session.conn.resp_cookies, older.resp_cookies)
  end

  defp invite(admin_session, email, role) do
    session =
      admin_session
      |> click_link("Users")
      |> fill_in("Email", with: email)
      |> select("Role", option: role)
      |> click_button("Invite")

    [url] = texts(session, "#link-url")
    link(url)
  end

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

  test "a right code after 5 minutes: log in again", %{conn: conn} do
    admin = set_password(user_fixture())

    conn
    |> visit(~p"/users/log-in")
    |> enter_password(admin.email, valid_user_password())
    |> leave_code_page_open(301)
    |> enter_code(code(admin))
    |> assert_path(~p"/users/log-in")
    |> assert_has("#flash-error", text: "Log in again: the code must follow within 5 minutes.")
    |> enter_password(admin.email, valid_user_password())
    |> enter_code(code(admin))
    |> assert_path(~p"/")
  end

  test "a new email address, after its link was opened", %{conn: conn} do
    analyst = set_password(user_fixture(%{role: :analyst}))
    new_email = unique_user_email()

    session =
      conn
      |> sign_in(analyst)
      |> click_link("Settings")
      |> fill_in("Email", with: new_email)
      |> click_button("Change Email")
      |> assert_has("#flash-info", text: "has been sent to the new address")

    assert_receive {:email, %{to: [{_name, ^new_email}], text_body: body}}

    session
    |> visit(link(body))
    |> assert_path(~p"/users/settings")
    |> assert_has("#flash-info", text: "Email changed successfully.")
    |> click_link("Log out")
    |> enter_password(analyst.email, valid_user_password())
    |> assert_has("#flash-error", text: "Invalid email or password")
    |> enter_password(new_email, valid_user_password())
    |> assert_path(~p"/")
  end

  test "an invited analyst: the link, a password, and in again", %{conn: conn} do
    email = unique_user_email()
    link = conn |> sign_in(set_password(user_fixture())) |> invite(email, "Analyst")

    conn
    |> visit(link)
    |> assert_has("h1", text: "Welcome #{email}")
    |> click_button("Confirm and log in only this time")
    |> assert_path(~p"/")
    |> click_link("Set a password")
    |> save_password(@new_password)
    |> assert_has("#flash-info", text: "Password updated successfully!")
    |> click_link("Log out")
    |> enter_password(email, @new_password)
    |> assert_path(~p"/")
    |> refute_has("a", text: "Users")
  end

  test "an invited admin: the link, two-step sign-in, a password, and in again", %{conn: conn} do
    email = unique_user_email()
    link = conn |> sign_in(set_password(user_fixture())) |> invite(email, "Admin")

    session =
      conn
      |> visit(link)
      |> click_button("Confirm and log in only this time")
      |> assert_path(~p"/users/two-step/setup")
      |> turn_on_two_step()
      |> click_link("I have saved them")
      |> click_link("Set a password")
      |> save_password(@new_password)
      |> click_link("Log out")
      |> enter_password(email, @new_password)
      |> assert_path(~p"/users/two-step")

    session
    |> enter_code(code(wait_for_next_code(email)))
    |> assert_path(~p"/")
    |> click_link("Users")
    |> assert_has("h1", text: "Users")
  end

  test "an admin who becomes an analyst loses the page they have open", %{conn: conn} do
    [admin, other] = for _ <- 1..2, do: set_password(user_fixture())
    open = conn |> sign_in(other) |> open_page("Sources")

    conn |> sign_in(admin) |> click_in_row(other, "Make analyst")

    open
    |> assert_disconnected()
    |> assert_path(~p"/")
    |> assert_has("#flash-error", text: "Only admins can open this page.")
    |> refute_has("a", text: "Sources")
  end

  test "an analyst who becomes an admin must set up two-step sign-in", %{conn: conn} do
    admin = set_password(user_fixture())
    analyst = set_password(user_fixture(%{role: :analyst}))
    open = conn |> sign_in(analyst) |> open_page("Blocklists")

    conn |> sign_in(admin) |> click_in_row(analyst, "Make admin")

    open
    |> assert_disconnected()
    |> assert_path(~p"/users/two-step/setup")
    |> turn_on_two_step()
    |> click_link("I have saved them")
    |> click_link("Sources")
    |> assert_has("h1", text: "Sources")
  end

  test "somebody who is removed is signed out, and cannot sign in", %{conn: conn} do
    admin = set_password(user_fixture())
    analyst = set_password(user_fixture(%{role: :analyst}))
    open = conn |> sign_in(analyst) |> open_page("Blocklists")

    conn |> sign_in(admin) |> click_in_row(analyst, "Remove")

    open
    |> assert_disconnected()
    |> assert_path(~p"/users/log-in")
    |> enter_password(analyst.email, valid_user_password())
    |> assert_has("#flash-error", text: "Invalid email or password")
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
