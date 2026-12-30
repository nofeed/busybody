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

  @doc "Asks for a link on the sign-in page. Returns the path in the email too."
  def ask_for_link(session, email) do
    session =
      within(session, "#login_form_magic", fn form ->
        form |> fill_in("Email", with: email) |> click_button("Log in with email")
      end)

    assert_receive {:email, %{to: [{_name, ^email}], text_body: body}}
    {assert_has(session, "#flash-info", text: "you will receive instructions"), link(body)}
  end

  @doc "The path of the sign-in link in an email or a log."
  def link(text) do
    [path] = Regex.run(~r"/users/log-in/[\w-]+", text)
    path
  end

  @doc "The key that the page for setting up two-step sign-in shows."
  def two_step_secret(session) do
    [key] = texts(session, "#secret")
    key |> String.replace(" ", "") |> Base.decode32!(padding: false)
  end

  def texts(session, selector) do
    session.view
    |> Phoenix.LiveViewTest.render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.query(selector)
    |> Enum.map(&LazyHTML.text/1)
  end
end
