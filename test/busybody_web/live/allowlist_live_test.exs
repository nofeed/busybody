defmodule BusybodyWeb.AllowlistLiveTest do
  use BusybodyWeb.ConnCase, async: true
  use Mimic

  import Busybody.AccountsFixtures
  import Phoenix.LiveViewTest

  alias Busybody.{Allowlist, Extractor}

  test "needs a signed-in user", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/allowlist")
  end

  describe "signed in" do
    setup :register_and_log_in_user

    defp add(view, text, name),
      do: view |> form("#allowlist-form", entry: %{text: text, name: name}) |> render_submit()

    test "adds and removes values", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      assert has_element?(view, "#no-entries")

      add(view, "45.9.148.1 acme.example.com", "Our office")
      assert has_element?(view, "#allowlist tr", "45[.]9[.]148[.]1")
      assert has_element?(view, ~s(#allowlist button[data-copy="45.9.148.1"]))
      assert has_element?(view, "#allowlist tr", "acme[.]example[.]com")

      for _ <- 1..2,
          do: view |> element("#allowlist tr:first-child button", "Remove") |> render_click()

      assert has_element?(view, "#no-entries")
    end

    test "takes domains with an unknown top-level domain", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")

      for text <- ["evil.zz dc01.internal", "evil[.]zz dc01[.]internal"] do
        add(view, text, "Our office")
        assert has_element?(view, "#allowlist tr", "evil[.]zz")
        assert has_element?(view, "#allowlist tr", "dc01[.]internal")

        for _ <- 1..2,
            do: view |> element("#allowlist tr:first-child button", "Remove") |> render_click()

        assert has_element?(view, "#no-entries")
      end
    end

    test "says what is wrong", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      add(view, "nothing here", "Our office")
      assert has_element?(view, "#flash-error", "No indicator found")
      add(view, "45.9.148.1", " ")
      assert has_element?(view, "#flash-error", "Give it a name")

      for name <- [String.duplicate("a", 101), "a" <> <<0>>] do
        add(view, "45.9.148.1", name)
        assert has_element?(view, "#flash-error", "Give it a shorter, plain name.")
      end

      add(view, "1.2.3.4/24", "Our office")
      assert has_element?(view, "#flash-error", "Enter 1[.]2[.]3[.]4 or 1[.]2[.]3[.]0/24.")
      add(view, "::ffff:1.2.3.4/120", "Our office")
      assert has_element?(view, "#flash-error", "Enter 1[.]2[.]3[.]4 or 1[.]2[.]3[.]0/24.")
      assert has_element?(view, "#no-entries")
    end

    test "refuses too much text, stops reading after a time, and works afterwards", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      add(view, String.duplicate("a.b ", 250_001), "Our office")
      assert has_element?(view, "#flash-error", "Too much text at once")

      allow(Extractor, self(), view.pid)
      Extractor |> stub(:timeout, fn -> 5_000 end) |> expect(:timeout, fn -> 10 end)
      add(view, String.duplicate("a.b ", 250_000), "Our office")
      assert has_element?(view, "#flash-error", "took too long to read")

      add(view, "45.9.148.1", "Our office")
      refute has_element?(view, "#flash-error")
      assert has_element?(view, "#allowlist tr", "45[.]9[.]148[.]1")
    end

    test "refuses the paste of an analyst without reading it", %{conn: conn} do
      conn = log_in_user(conn, user_fixture(%{role: :analyst}))
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      allow(Extractor, self(), view.pid)
      reject(&Extractor.extract/2)
      Process.flag(:trap_exit, true)

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          paste = %{"entry" => %{"text" => "secret.example", "name" => "Ours"}}
          assert {{:function_clause, _}, _} = catch_exit(render_submit(view, "add", paste))
        end)

      assert log =~ "Crashed: FunctionClauseError at BusybodyWeb.AllowlistLive.handle_event/3"
      refute log =~ "secret"
      assert Allowlist.list_added() == []
    end

    test "shows what is built in", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      refute has_element?(view, "#presets")

      :ok = Allowlist.install_presets()
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      assert has_element?(view, "#presets", "Cloudflare DNS (4)")
    end
  end
end
