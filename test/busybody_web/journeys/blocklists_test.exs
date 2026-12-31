defmodule BusybodyWeb.Journeys.BlocklistsTest do
  # Not async: storing a value keeps the lock on scoring until the test ends.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.SourcesFixtures
  import BusybodyWeb.Journeys
  import PhoenixTest

  alias Busybody.Intel

  @alert "Outbound connection to 45.155.205[.]233 blocked, also 91.92.240[.]10"
  @known "45.155.205.233"
  @other "91.92.240.10"

  setup do
    report = &%{type: :ipv4, value: &1, raw: %{}}
    Intel.ingest(source_fixture(), Enum.map([@known, @other], report), DateTime.utc_now())
    :ok
  end

  defp save_search(session) do
    session =
      session
      |> look_up(@alert)
      |> fill_in("Name of the blocklist", with: "Firewall")
      |> click_button("Save 2 values")
      |> assert_has("#new-token", text: "Copy this address now", timeout: 1000)

    assert %{success: 1} = Oban.drain_queue(queue: :default)
    session
  end

  test "a search becomes a blocklist, and a false positive leaves it", %{conn: conn} do
    session = conn |> sign_in(set_password(user_fixture(%{role: :analyst}))) |> save_search()
    address = shown_address(session)
    assert pull(address) == {200, [@known, @other]}

    session
    |> click_link("45[.]155[.]205[.]233")
    |> click_button("Mark false positive")
    |> assert_has("#false-positive-question", text: "This takes it off 1 blocklist.")
    |> click_button("#mark-false-positive", "Mark false positive")
    |> assert_has("#false-positive", text: "It is off every blocklist")

    assert pull(address) == {200, [@other]}
  end

  test "a value on “Never block” leaves the blocklist", %{conn: conn} do
    session = conn |> sign_in(set_password(user_fixture())) |> save_search()
    address = shown_address(session)
    assert pull(address) == {200, [@known, @other]}

    session
    |> click_link("Blocklists")
    |> click_link("Never block")
    |> fill_in("Values", with: @known)
    |> fill_in("Name", with: "Our office")
    |> click_button("Add")
    |> assert_has("#allowlist", text: "Our office")

    assert pull(address) == {200, [@other]}
  end

  test "after a new token, the old address is refused", %{conn: conn} do
    session = conn |> sign_in(set_password(user_fixture())) |> save_search()
    old = shown_address(session)

    new =
      session
      |> click_link("Firewall")
      |> click_button("New token")
      |> shown_address()

    assert {401, _refusal} = pull(old)
    assert pull(new) == {200, [@known, @other]}
  end
end
