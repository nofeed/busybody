defmodule BusybodyWeb.Journeys do
  @moduledoc "Steps that several journeys take on the sign-in pages."

  use BusybodyWeb, :verified_routes

  import ExUnit.Assertions
  import PhoenixTest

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
    [path] = Regex.run(~r"/users/log-in/[\w-]+", text)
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

  def texts(session, selector) do
    session.view
    |> Phoenix.LiveViewTest.render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.query(selector)
    |> Enum.map(&LazyHTML.text/1)
  end
end
