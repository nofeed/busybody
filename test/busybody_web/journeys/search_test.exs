defmodule BusybodyWeb.Journeys.SearchTest do
  # Not async: storing a value keeps the lock on scoring until the test ends.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.SourcesFixtures
  import BusybodyWeb.Journeys
  import PhoenixTest

  alias Busybody.Intel

  test "25,000 values, part by part, with a blocklist from the second", %{conn: conn} do
    addresses = for n <- 1..25_000, do: "45.#{div(n, 65_536)}.#{div(n, 256)}.#{rem(n, 256)}"
    known = Enum.map([10, 15_000, 24_000], &Enum.at(addresses, &1))
    reports = Enum.map(known, &%{type: :ipv4, value: &1, raw: %{}})
    Intel.ingest(source_fixture(), reports, DateTime.utc_now())

    session =
      conn
      |> sign_in(set_password(user_fixture(%{role: :analyst})))
      |> look_up(Enum.join(addresses, "\n"))
      |> assert_has("#search-summary", text: "This text holds 25,000 values.")
      |> assert_has("#checked-so-far", text: "10,000 of 25,000. Known among them: 1.")
      |> click_button("Check the next 10,000")
      |> assert_has("#checked-so-far",
        text: "20,000 of 25,000. Known among them: 2.",
        timeout: 10_000
      )
      |> fill_in("Name of the blocklist", with: "Second part")
      |> click_button("Save 10000 values")
      |> assert_has("#new-token", timeout: 10_000)

    assert %{success: 1} = Oban.drain_queue(queue: :default)
    assert {200, lines} = session |> shown_address() |> pull()
    assert Enum.sort(lines) == addresses |> Enum.slice(10_000, 10_000) |> Enum.sort()

    # What is typed after the search is looked up only by "Look up".
    session
    |> fill_in("Values to look up", with: "8.8.8.8")
    |> click_button("Check the next 5,000")
    |> assert_has("#checked-so-far",
      text: "25,000 of 25,000. Known among them: 3.",
      timeout: 10_000
    )
    |> click_button("Look up")
    |> assert_has("#search-summary", text: "Found 1 indicator", timeout: 1000)
    |> refute_has("#checked-so-far")
  end
end
