defmodule BusybodyWeb.SearchLiveTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.SourcesFixtures
  import Phoenix.LiveViewTest

  alias Busybody.Intel

  test "needs a signed-in user", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/")
  end

  describe "signed in" do
    setup :register_and_log_in_user

    setup do
      source = source_fixture(%{name: "ThreatFox", confidence: 90})

      Intel.ingest(
        source,
        [
          %{type: :ipv4, value: "8.8.8.8", raw: %{}, labels: ["AsyncRAT", "botnet C2"]},
          %{type: :domain, value: "evil.com", raw: %{}, confidence: 40}
        ],
        DateTime.utc_now()
      )

      :ok
    end

    defp search(view, text),
      do: view |> form("#search-form", search: %{q: text}) |> render_submit()

    test "starts empty", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      assert has_element?(view, "#search-form")
      refute has_element?(view, "#search-summary")
      refute has_element?(view, "#search-filters")
    end

    test "shows what is known and what is not", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "8.8.8[.]8, evil.com\nhxxp://other.com/a")

      assert has_element?(view, "#search-summary", "Found 3 indicators: 1 Domain, 1 IPv4, 1 URL.")
      assert has_element?(view, "#known-rows tr", "8.8.8.8")
      assert has_element?(view, "#known-rows tr", "Malicious · 90")
      assert has_element?(view, "#known-rows tr", "AsyncRAT, botnet C2")
      assert has_element?(view, "#known-rows tr", "Suspicious · 40")
      assert has_element?(view, "#missing-rows tr", "hxxp://other.com/a")

      assert_patch(view)
    end

    test "opens from a link", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/?q=evil.com")
      assert has_element?(view, "#known-rows tr", "evil.com")
    end

    test "filters by type and verdict", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/?#{%{q: "8.8.8.8 evil.com other.com"}}")
      filter = &render_change(element(view, "#search-filters"), &1)

      filter.(%{types: ["Domain"], verdicts: ["malicious", "suspicious", "missing"]})
      refute has_element?(view, "#known-rows tr", "8.8.8.8")
      assert has_element?(view, "#known-rows tr", "evil.com")
      assert has_element?(view, "#missing-rows tr", "other.com")

      filter.(%{types: ["Domain", "IPv4"], verdicts: ["malicious"]})
      assert has_element?(view, "#known-rows tr", "8.8.8.8")
      refute has_element?(view, "#known-rows tr", "evil.com")
      refute has_element?(view, "#missing")

      # What a browser sends when no box is ticked.
      render_change(view, "filter", %{})
      assert has_element?(view, "#all-hidden")
      assert has_element?(view, "#search-filters", "IPv4")
    end

    test "says when the text holds no indicator", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, "hello")
      assert has_element?(view, "#search-summary", "No indicator found")
    end

    test "refuses text that would not fit in the address", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/")
      search(view, String.duplicate("evil.com ", 1_000))
      assert has_element?(view, "#flash-error", "Too much text")
    end

    test "ignores a malformed query", %{conn: conn} do
      {:ok, view, _html} = live(conn, "/?q[]=evil.com")
      refute has_element?(view, "#search-summary")
    end

    test "leads to the indicator", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/?q=8.8.8.8")

      {:ok, indicator, _html} =
        view |> element("#known-rows a", "8.8.8.8") |> render_click() |> follow_redirect(conn)

      assert has_element?(indicator, "#indicator-value", "8.8.8.8")
    end
  end
end
