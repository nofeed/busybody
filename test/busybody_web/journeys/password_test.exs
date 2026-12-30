defmodule BusybodyWeb.Journeys.PasswordTest do
  # Not async: another test that captures the log would find the link of the first admin in it.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import ExUnit.CaptureLog
  import PhoenixTest

  alias Busybody.{Accounts, Repo}
  alias Busybody.Accounts.{User, UserToken}
  alias BusybodyWeb.FirstAdmin

  @new_password "a new long password"
  @used "That code was already used. Wait until your app shows the next one."

  defp save_password(session, password) do
    session
    |> visit(~p"/users/settings")
    |> fill_in("New password", with: password)
    |> fill_in("Confirm new password", with: password)
    |> click_button("Save Password")
  end

  defp assert_saved(session) do
    session
    |> assert_has("#flash-info", text: "Password updated successfully!")
    |> refute_has("#two_step_form")
    |> visit(~p"/sources")
    |> assert_path(~p"/sources")
  end

  defp signed_in_minutes_ago(minutes) do
    time = DateTime.add(DateTime.utc_now(:second), -minutes, :minute)
    Repo.update_all(UserToken, set: [authenticated_at: time])
  end

  test "the first admin turns on two-step sign-in, then sets a first password", %{conn: conn} do
    log = capture_log(fn -> FirstAdmin.log_link("boss@example.com") end)
    setup = conn |> visit(link(log)) |> click_button("Confirm and log in only this time")

    setup
    |> fill_in("Then enter the 6 digits it shows",
      with: NimbleTOTP.verification_code(two_step_secret(setup))
    )
    |> click_button("Turn on")
    |> click_link("I have saved them")
    |> save_password(@new_password)
    |> assert_saved()
    |> click_link("Log out")
    |> visit(~p"/users/log-in")
    |> enter_password("boss@example.com", @new_password)
    |> assert_path(~p"/users/two-step")
  end

  test "an admin changes the password right after signing in with a code", %{conn: conn} do
    admin = set_password(user_fixture())

    conn
    |> visit(~p"/users/log-in")
    |> enter_password(admin.email, valid_user_password())
    |> enter_code(code(admin))
    |> save_password(@new_password)
    |> assert_saved()
    |> click_link("Log out")
    |> visit(~p"/users/log-in")
    |> enter_password(admin.email, valid_user_password())
    |> assert_has("#flash-error", text: "Invalid email or password")
  end

  test "a new password signs out other browsers, and doesn't count as a new sign-in", %{
    conn: conn
  } do
    admin = set_password(user_fixture())
    other = conn |> log_in_user(admin) |> visit(~p"/")
    mine = conn |> log_in_user(admin) |> visit(~p"/users/settings")
    signed_in_minutes_ago(15)

    mine
    |> fill_in("New password", with: @new_password)
    |> fill_in("Confirm new password", with: @new_password)
    |> click_button("Save Password")
    |> assert_saved()
    |> visit(~p"/users/settings")
    |> assert_path(~p"/users/log-in")
    |> assert_has("#flash-error", text: "You must re-authenticate")

    other |> visit(~p"/") |> assert_path(~p"/users/log-in")
  end

  test "settings after 10 minutes: sign in again, then save", %{conn: conn} do
    admin = set_password(user_fixture())
    session = conn |> log_in_user(admin) |> visit(~p"/")
    signed_in_minutes_ago(11)

    session
    |> visit(~p"/users/settings")
    |> assert_path(~p"/users/log-in")
    |> within("#login_form_password", fn form ->
      form
      |> fill_in("Password", with: valid_user_password())
      |> click_button("Log in only this time")
    end)
    |> enter_code(code(admin))
    |> assert_path(~p"/users/settings")
    |> save_password(@new_password)
    |> assert_saved()
  end

  test "a code that was used says so, and the next one works", %{conn: conn} do
    admin = set_password(user_fixture())
    used = code(admin)

    again =
      conn
      |> visit(~p"/users/log-in")
      |> enter_password(admin.email, valid_user_password())
      |> enter_code(used)
      |> assert_path(~p"/")
      |> click_link("Log out")
      |> visit(~p"/users/log-in")
      |> enter_password(admin.email, valid_user_password())
      |> enter_code(used)
      |> assert_path(~p"/users/two-step")
      |> assert_has("#flash-error", text: @used)

    # As if the code had been used 60 seconds earlier.
    user = Repo.get!(User, admin.id)
    two_step = Map.update!(user.two_step, "used_at", &(&1 - 60))
    user |> Ecto.Changeset.change(two_step: two_step) |> Repo.update!()

    again |> enter_code(code(admin)) |> assert_path(~p"/")
  end

  test "the previous code leaves the present one usable" do
    admin = user_fixture()
    previous = previous_code(admin.two_step["secret"])

    assert {:ok, _} = Accounts.sign_in_with_code(admin.id, previous, "password", "192.0.2.1")

    assert {:error, :already_used} =
             Accounts.sign_in_with_code(admin.id, previous, "password", "192.0.2.1")

    assert {:ok, _} = Accounts.sign_in_with_code(admin.id, code(admin), "password", "192.0.2.1")
  end

  test "a lost phone: a backup code once, then another admin resets it", %{conn: conn} do
    admin = set_password(user_fixture())
    helper = user_fixture()

    lost = fn ->
      conn |> visit(~p"/users/log-in") |> enter_password(admin.email, valid_user_password())
    end

    lost.() |> enter_code(valid_backup_code()) |> assert_path(~p"/")

    lost.()
    |> enter_code(valid_backup_code())
    |> assert_has("#flash-error", text: "That code is not right.")

    conn
    |> log_in_user(helper)
    |> visit(~p"/users")
    |> within("#user-#{admin.id}", &click_button(&1, "Reset two-step"))

    lost.() |> assert_path(~p"/users/two-step/setup") |> assert_has("#qr-code")
  end

  test "a forgotten password: a link from an email, a code, then a new password", %{conn: conn} do
    admin = set_password(user_fixture())
    assert_receive {:email, _fixture}

    {session, link} = conn |> visit(~p"/users/log-in") |> ask_for_link(admin.email)

    session
    |> visit(link)
    |> click_button("Log me in only this time")
    |> enter_code(code(admin))
    |> save_password(@new_password)
    |> assert_saved()
    |> click_link("Log out")
    |> visit(~p"/users/log-in")
    |> enter_password(admin.email, @new_password)
    |> assert_path(~p"/users/two-step")
  end

  test "five wrong codes make the user wait, and the page says how long", %{conn: conn} do
    admin = set_password(user_fixture())

    session =
      conn
      |> visit(~p"/users/log-in")
      |> enter_password(admin.email, valid_user_password())

    1..5
    |> Enum.reduce(session, fn _, session -> enter_code(session, "wrong") end)
    |> enter_code(code(admin))
    |> assert_path(~p"/users/two-step")
    |> assert_has("#flash-error", text: "Too many attempts. Try again in 1 minute.")
  end
end
