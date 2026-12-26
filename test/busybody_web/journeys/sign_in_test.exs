defmodule BusybodyWeb.Journeys.SignInTest do
  # Not async: another test that captures the log would find the link of the first admin in it.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest, only: [render: 1]
  import PhoenixTest

  alias BusybodyWeb.FirstAdmin

  @search_page "What do we know about this?"

  defp enter_password(session, email, password) do
    within(session, "#login_form_password", fn form ->
      form
      |> fill_in("Email", with: email)
      |> fill_in("Password", with: password)
      |> click_button("Log in only this time")
    end)
  end

  defp enter_code(session, code),
    do: session |> fill_in("Code", with: code) |> click_button("Log in")

  defp ask_for_link(session, email) do
    session =
      within(session, "#login_form_magic", fn form ->
        form |> fill_in("Email", with: email) |> click_button("Log in with email")
      end)

    assert_receive {:email, %{to: [{_name, ^email}], text_body: body}}
    {assert_has(session, "#flash-info", text: "you will receive instructions"), link(body)}
  end

  defp link(text) do
    [path] = Regex.run(~r"/users/log-in/[\w-]+", text)
    path
  end

  defp texts(session, selector) do
    session.view
    |> render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.query(selector)
    |> Enum.map(&LazyHTML.text/1)
  end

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
    |> enter_code(NimbleTOTP.verification_code(admin.two_step["secret"]))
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

    [key] = texts(setup, "#secret")
    secret = key |> String.replace(" ", "") |> Base.decode32!(padding: false)

    done =
      setup
      |> fill_in("Then enter the 6 digits it shows", with: "not a code")
      |> click_button("Turn on")
      |> assert_has("#flash-error", text: "That code is not right.")
      |> fill_in("Then enter the 6 digits it shows", with: NimbleTOTP.verification_code(secret))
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
