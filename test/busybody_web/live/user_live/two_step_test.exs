defmodule BusybodyWeb.UserLive.TwoStepTest do
  use BusybodyWeb.ConnCase, async: true

  import Phoenix.LiveViewTest
  import Busybody.AccountsFixtures

  alias Busybody.Accounts

  defp code(user), do: NimbleTOTP.verification_code(user.two_step["secret"])

  defp sign_in(conn, user, params \\ %{}) do
    post(conn, ~p"/users/log-in", %{
      "user" => Map.merge(%{"email" => user.email, "password" => valid_user_password()}, params)
    })
  end

  describe "after a right password" do
    setup do
      %{admin: set_password(user_fixture())}
    end

    test "asks for the code, then signs in", %{conn: conn, admin: admin} do
      conn = sign_in(conn, admin, %{"remember_me" => "true"})
      assert redirected_to(conn) == ~p"/users/two-step"
      refute get_session(conn, :user_token)

      {:ok, lv, _html} = live(conn, ~p"/users/two-step")
      assert has_element?(lv, "#two_step_form")

      conn = post(conn, ~p"/users/two-step", %{"user" => %{"code" => code(admin)}})
      assert redirected_to(conn) == ~p"/"
      assert get_session(conn, :user_token)
      assert conn.resp_cookies["_busybody_web_user_remember_me"]
      refute get_session(conn, :two_step)
    end

    test "a wrong code asks again", %{conn: conn, admin: admin} do
      conn = conn |> sign_in(admin) |> post(~p"/users/two-step", %{"user" => %{"code" => "1"}})

      assert redirected_to(conn) == ~p"/users/two-step"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) == "That code is not right."
      refute get_session(conn, :user_token)
    end

    test "a used code says to wait for the next", %{conn: conn, admin: admin} do
      params = %{"user" => %{"code" => code(admin)}}
      conn |> sign_in(admin) |> post(~p"/users/two-step", params)
      conn = conn |> sign_in(admin) |> post(~p"/users/two-step", params)

      assert redirected_to(conn) == ~p"/users/two-step"

      assert Phoenix.Flash.get(conn.assigns.flash, :error) ==
               "That code was already used. Wait until your app shows the next one."

      refute get_session(conn, :user_token)
    end

    test "the code must follow within 5 minutes", %{conn: conn, admin: admin} do
      pending = %{"id" => admin.id, "method" => "password", "info" => "Hi", "until" => 0}
      conn = conn |> init_test_session(two_step: pending)

      assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/users/two-step")

      conn = post(conn, ~p"/users/two-step", %{"user" => %{"code" => code(admin)}})
      assert redirected_to(conn) == ~p"/users/log-in"
      refute get_session(conn, :user_token)
    end
  end

  test "a new password asks for no code, is no new sign-in, and ends the other sessions", %{
    conn: conn
  } do
    admin = user_fixture()
    other_session = Accounts.generate_user_session_token(admin)
    signed_in_at = DateTime.add(DateTime.utc_now(:second), -15, :minute)
    conn = log_in_user(conn, admin, token_authenticated_at: signed_in_at)

    params = %{"user" => %{"password" => "new valid password"}}
    conn = post(conn, ~p"/users/update-password", params)

    assert redirected_to(conn) == ~p"/"
    assert Phoenix.Flash.get(conn.assigns.flash, :info) == "Password updated successfully!"
    assert {:ok, _lv, _html} = live(conn, ~p"/")
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/users/settings")
    refute Accounts.get_user_by_session_token(other_session)
  end

  test "the code page needs a right password first", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/users/two-step")
  end

  describe "an admin without it" do
    setup %{conn: conn} do
      admin = user_fixture() |> Ecto.Changeset.change(two_step: nil) |> Busybody.Repo.update!()
      %{conn: log_in_user(conn, admin), admin: admin}
    end

    test "must set it up before anything else", %{conn: conn} do
      assert {:error, {:redirect, %{to: "/users/two-step/setup"}}} = live(conn, ~p"/")
      assert {:error, {:redirect, %{to: "/users/two-step/setup"}}} = live(conn, ~p"/users")

      assert conn |> post(~p"/users/update-password", %{}) |> redirected_to() ==
               "/users/two-step/setup"
    end

    test "sets it up with the key, and sees the backup codes once", %{conn: conn} do
      {:ok, lv, _html} = live(conn, ~p"/users/two-step/setup")
      assert has_element?(lv, "#qr-code")

      lv |> form("#two_step_setup_form", setup: %{code: "x"}) |> render_submit()
      assert has_element?(lv, "#flash-error")

      secret = lv |> element("#secret") |> render() |> LazyHTML.from_fragment() |> LazyHTML.text()
      secret = secret |> String.replace(" ", "") |> Base.decode32!(padding: false)
      code = NimbleTOTP.verification_code(secret)

      lv |> form("#two_step_setup_form", setup: %{code: code}) |> render_submit()
      assert lv |> element("#backup-codes li") |> has_element?()

      assert {:ok, _lv, _html} = live(conn, ~p"/")
      {:ok, lv, _html} = live(conn, ~p"/users/two-step/setup")
      assert has_element?(lv, "#already-on")
    end
  end

  test "an analyst need not set it up, and can from the settings", %{conn: conn} do
    analyst = user_fixture(%{role: :analyst})
    conn = log_in_user(conn, analyst)

    assert {:ok, _lv, _html} = live(conn, ~p"/")
    {:ok, lv, _html} = live(conn, ~p"/users/settings")
    assert has_element?(lv, ~s(#two-step a[href="/users/two-step/setup"]))
  end

  test "setting it up needs a recent sign-in", %{conn: conn} do
    long_ago = DateTime.add(DateTime.utc_now(:second), -11, :minute)
    analyst = user_fixture(%{role: :analyst})
    conn = log_in_user(conn, analyst, token_authenticated_at: long_ago)

    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/users/two-step/setup")
  end

  test "an admin resets it for another user", %{conn: conn} do
    other = user_fixture()
    {:ok, lv, _html} = conn |> log_in_user(user_fixture()) |> live(~p"/users")

    lv |> element("#user-#{other.id} button", "Reset two-step") |> render_click()
    refute Accounts.two_step?(Busybody.Repo.get!(Accounts.User, other.id))
    refute has_element?(lv, "#user-#{other.id} button", "Reset two-step")
  end
end
