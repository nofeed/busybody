defmodule BusybodyWeb.Journeys do
  @moduledoc "Steps that several journeys take on the sign-in pages."

  use BusybodyWeb, :verified_routes

  import Busybody.AccountsFixtures, only: [code: 1, valid_user_password: 0]
  import ExUnit.Assertions
  import Phoenix.ConnTest, only: [build_conn: 0, get: 2]
  import PhoenixTest

  @endpoint BusybodyWeb.Endpoint

  @doc "Signs in somebody who has `valid_user_password/0`, with a code if they need one."
  def sign_in(conn, user) do
    session =
      conn |> visit(~p"/users/log-in") |> enter_password(user.email, valid_user_password())

    if user.two_step, do: enter_code(session, code(user)), else: session
  end

  def enter_password(session, email, password) do
    within(session, "#login_form_password", fn form ->
      form
      |> fill_in("Email", with: email)
      |> fill_in("Password", with: password)
      |> click_button("Log in only this time")
    end)
  end

  def enter_code(session, code),
    do: session |> fill_in("Code", with: code) |> click_button("Log in")

  def ask_for_link(session, email) do
    session =
      within(session, "#login_form_magic", fn form ->
        form |> fill_in("Email", with: email) |> click_button("Log in with email")
      end)

    assert_receive {:email, %{to: [{_name, ^email}], text_body: body}}
    {assert_has(session, "#flash-info", text: "you will receive instructions"), link(body)}
  end

  def link(text) do
    [path] = Regex.run(~r"/users/(?:log-in|settings/confirm-email)/[\w-]+", text)
    path
  end

  def turn_on_two_step(session) do
    [key] = texts(session, "#secret")
    secret = key |> String.replace(" ", "") |> Base.decode32!(padding: false)

    session
    |> fill_in("Then enter the 6 digits it shows", with: NimbleTOTP.verification_code(secret))
    |> click_button("Turn on")
    |> assert_has("#backup-codes li", count: 10)
  end

  @doc "Makes the code that `email` used last one of a minute earlier, so that the present one works."
  def wait_for_next_code(email) do
    user = Busybody.Accounts.get_user_by_email(email)
    two_step = Map.update!(user.two_step, "used_at", &(&1 - 60))
    user |> Ecto.Changeset.change(two_step: two_step) |> Busybody.Repo.update!()
  end

  def save_password(session, password) do
    session
    |> visit(~p"/users/settings")
    |> fill_in("New password", with: password)
    |> fill_in("Confirm new password", with: password)
    |> click_button("Save Password")
  end

  @doc "Makes every session as old as if its user had signed in then."
  def signed_in_minutes_ago(minutes) do
    time = DateTime.add(DateTime.utc_now(:second), -minutes, :minute)
    Busybody.Repo.update_all(Busybody.Accounts.UserToken, set: [authenticated_at: time])
  end

  def open_page(session, link) do
    session = click_link(session, link)
    BusybodyWeb.Endpoint.subscribe(Plug.Conn.get_session(session.conn, :live_socket_id))
    session
  end

  @doc "What a browser does with an open page whose session ends: it connects again."
  def assert_disconnected(session) do
    assert_receive %{event: "disconnect", topic: topic}
    assert topic == Plug.Conn.get_session(session.conn, :live_socket_id)
    visit(session, session.current_path)
  end

  def look_up(session, text) do
    session
    |> fill_in("Values to look up", with: text)
    |> click_button("Look up")
    |> assert_has("#known", timeout: 10_000)
  end

  @doc "The address of a blocklist with its token, from the page that shows it once."
  def shown_address(session) do
    [url] = texts(session, "#token-url")
    String.trim(url)
  end

  @doc "What a firewall gets at the address: the status, and the lines."
  def pull(address) do
    %URI{path: path, query: query} = URI.parse(address)
    conn = get(build_conn(), "#{path}?#{query}")
    {conn.status, String.split(conn.resp_body, "\n", trim: true)}
  end

  def texts(session, selector) do
    session.view
    |> Phoenix.LiveViewTest.render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.query(selector)
    |> Enum.map(&LazyHTML.text/1)
  end
end
