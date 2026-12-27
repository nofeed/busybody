defmodule BusybodyWeb.FirstAdminTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures
  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  alias BusybodyWeb.FirstAdmin

  test "logs a link that signs the first admin in", %{conn: conn} do
    log = capture_log(fn -> FirstAdmin.log_link("boss@example.com") end)
    [path] = Regex.run(~r"/users/log-in/[\w-]+", log)
    {:ok, _view, html} = live(conn, path)
    assert html =~ "boss@example.com"
  end

  test "says what is missing" do
    for email <- [nil, ""],
        do: assert(capture_log(fn -> FirstAdmin.log_link(email) end) =~ "BUSYBODY_ADMIN_EMAIL")
  end

  test "is quiet once an admin has signed in" do
    user_fixture()
    refute capture_log(fn -> FirstAdmin.log_link("other@example.com") end) =~ "Setup: sign in"
    refute Busybody.Accounts.get_user_by_email("other@example.com")
  end
end
