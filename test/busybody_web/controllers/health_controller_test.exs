defmodule BusybodyWeb.HealthControllerTest do
  use BusybodyWeb.ConnCase, async: true

  test "is ok without a session, and says nothing else", %{conn: conn} do
    conn = get(conn, ~p"/healthz")
    assert text_response(conn, 200) == "ok"
    assert conn.resp_cookies == %{}
  end

  @tag :capture_log
  test "fails when the database can't be reached", %{conn: conn} do
    conn = without_database(fn -> get(conn, ~p"/healthz") end)
    assert text_response(conn, 503) == "unavailable"
  end
end
