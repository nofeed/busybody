defmodule BusybodyWeb.RequestLogTest do
  # Not async: the level of a logger is global.
  use BusybodyWeb.ConnCase, async: false

  import ExUnit.CaptureLog

  alias Busybody.Sources.Connector

  setup :register_and_log_in_user

  setup do
    Logger.put_module_level(Phoenix.Logger, :info)
    on_exit(fn -> Logger.delete_module_level(Phoenix.Logger) end)
  end

  test "a token in the address of a page is not logged", %{conn: conn} do
    log =
      capture_log(fn ->
        get(conn, ~p"/users/log-in")
        get(build_conn(), ~p"/users/log-in/visible-secret")
        get(conn, ~p"/users/settings/confirm-email/visible-secret")
        get(build_conn(), ~p"/feeds/none.txt?token=visible-secret")
      end)

    assert log =~ "GET /users/log-in\n"
    assert log =~ "GET /feeds/none.txt\n"
    refute log =~ "visible-secret"
  end

  test "codes and the secrets of sources are not logged" do
    secrets =
      for name <- Connector.names(),
          field <- Connector.module(name).config_schema(),
          field.secret,
          do: field.key

    assert "auth_key" in secrets

    keys = ["code" | secrets]

    assert Phoenix.Logger.filter_values(Map.from_keys(keys, "visible")) ==
             Map.from_keys(keys, "[FILTERED]")
  end
end
