defmodule BusybodyWeb.CrashLogTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures
  import Busybody.SourcesFixtures
  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  defp crash(view) do
    Process.flag(:trap_exit, true)
    capture_log(fn -> catch_exit(render_click(view, "missing", %{"value" => "secret event"})) end)
  end

  describe "a page that crashes logs where it was, and nothing it holds:" do
    test "a paste", %{conn: conn} do
      %{conn: conn} = register_and_log_in_user(%{conn: conn})
      {:ok, view, _html} = live(conn, ~p"/")
      view |> form("#search-form", search: %{paste: "secret.example.com"}) |> render_submit()
      render_async(view, 10_000)

      log = crash(view)

      assert log =~
               ~r"Crashed: FunctionClauseError at BusybodyWeb\.SearchLive\.handle_event/3:\d+"

      refute log =~ "secret"
    end

    test "the password of a source", %{conn: conn} do
      conn = log_in_user(conn, user_fixture(%{role: :admin}))
      source = source_fixture(%{connector: "urlhaus"})
      {:ok, view, _html} = live(conn, ~p"/sources/#{source}/edit")
      view |> form("#source-form", source: %{auth_key: "secret key"}) |> render_change()

      log = crash(view)
      assert log =~ "Crashed: FunctionClauseError at BusybodyWeb.SourceLive.Form.handle_event/3"
      refute log =~ "secret"
    end
  end

  test "an exit is logged without its reason" do
    log =
      capture_log(fn ->
        {:ok, pid} = Task.start(fn -> exit({:timeout, {GenServer, :call, ["secret"]}}) end)
        ref = Process.monitor(pid)
        assert_receive {:DOWN, ^ref, :process, ^pid, _reason}
      end)

    assert log =~ "Crashed: exit, timeout"
    refute log =~ "secret"
  end

  test "Phoenix does not log the crash of a page a second time, with its message" do
    refute :logger.allow(:error, Phoenix.Channel.Server)
  end
end
