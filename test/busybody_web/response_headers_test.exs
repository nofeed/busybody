defmodule BusybodyWeb.ResponseHeadersTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures

  test "no answer can be put in a frame, or use the camera and the like", %{conn: conn} do
    for path <- ["/users/log-in", "/feeds/none.txt", "/healthz", "/robots.txt", "/no-such-page"] do
      conn = get(conn, path)
      assert [policy] = get_resp_header(conn, "content-security-policy")
      assert policy =~ "frame-ancestors 'none'", path
      assert [permissions] = get_resp_header(conn, "permissions-policy")
      assert permissions =~ "camera=()", path
    end
  end

  test "browsers keep no page behind sign-in", %{conn: conn} do
    admin = two_step_fixture(user_fixture())

    for path <- [~p"/", ~p"/blocklists", ~p"/sources", ~p"/users", ~p"/users/settings"] do
      conn = conn |> log_in_user(admin) |> get(path)
      assert html_response(conn, 200)
      assert get_resp_header(conn, "cache-control") == ["no-store"], path
    end

    conn = conn |> log_in_user(user_fixture()) |> get(~p"/users/two-step/setup")
    assert html_response(conn, 200)
    assert get_resp_header(conn, "cache-control") == ["no-store"]
  end
end
