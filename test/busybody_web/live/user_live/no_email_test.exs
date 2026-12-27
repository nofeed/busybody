defmodule BusybodyWeb.UserLive.NoEmailTest do
  # Not async: it changes the settings of the mailer, as they are in production.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  setup do
    before = Application.fetch_env!(:busybody, Busybody.Mailer)
    local = Application.fetch_env(:swoosh, :local)
    Application.put_env(:busybody, Busybody.Mailer, adapter: Swoosh.Adapters.Local)
    Application.put_env(:swoosh, :local, false)

    on_exit(fn ->
      Application.put_env(:busybody, Busybody.Mailer, before)

      case local do
        {:ok, value} -> Application.put_env(:swoosh, :local, value)
        :error -> Application.delete_env(:swoosh, :local)
      end
    end)
  end

  # Whether an address has an account must not show.
  defp assert_refused(view, event, email) do
    Process.flag(:trap_exit, true)

    log =
      capture_log(fn ->
        catch_exit(render_click(view, event, %{"user" => %{"email" => email}}))
      end)

    assert log =~ "Crashed: MatchError"
  end

  test "the login page offers only a password", %{conn: conn} do
    user = user_fixture()

    for email <- [user.email, "nobody@example.com"] do
      {:ok, view, _html} = live(conn, ~p"/users/log-in")
      assert has_element?(view, "#login_form_password")
      assert has_element?(view, "#no-email", "Ask an admin")
      refute has_element?(view, "#login_form_magic")
      refute has_element?(view, "a[href='/dev/mailbox']")
      assert_refused(view, "submit_magic", email)
    end
  end

  test "the settings do not offer to change the address", %{conn: conn} do
    {:ok, view, _html} = conn |> log_in_user(user_fixture()) |> live(~p"/users/settings")
    assert has_element?(view, "#password_form")
    refute has_element?(view, "#email_form")
    assert_refused(view, "update_email", "new@example.com")
  end
end
