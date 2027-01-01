defmodule BusybodyWeb.Journeys.SourcesTest do
  # Not async: storing a value keeps the lock on scoring until the test ends.
  use BusybodyWeb.ConnCase, async: false
  use Oban.Testing, repo: Busybody.Repo

  import Busybody.AccountsFixtures
  import BusybodyWeb.Journeys
  import PhoenixTest

  alias Busybody.{Repo, Sources}
  alias Busybody.Sources.{HTTP, Source}

  @malware "http://154.23.110.237:30116/.i"

  test "a source is turned on and read, and what it reports reaches a blocklist", %{conn: conn} do
    feed = File.read!("test/support/feeds/urlhaus.json")
    Req.Test.stub(HTTP, &Plug.Conn.send_resp(&1, 200, feed))
    Sources.install_presets()
    row = "#source-#{Repo.get_by!(Source, name: "URLhaus").id}"

    session =
      conn
      |> sign_in(set_password(user_fixture()))
      |> click_link("Sources")
      |> within(row, &click_link(&1, "Edit"))
      |> fill_in("Auth-Key (not set)", with: "a key")
      |> click_button("Save")
      |> assert_path(~p"/sources")
      |> within(row, &click_button(&1, "Accept terms…"))
      |> click_button("I accept the terms")
      |> within(row, &click_button(&1, "Enable"))
      |> within(row, &click_button(&1, "Run now"))
      |> assert_has("#flash-info", text: "Fetching now.")

    assert %{success: 1} = Oban.drain_queue(queue: :fetch)

    session =
      session
      |> click_link("URLhaus")
      |> assert_has("section", text: "Done")
      |> click_link("Search")
      |> look_up("Downloaded from hxxp://154.23.110[.]237:30116/.i")
      |> click_link("Save this filter as blocklist…")
      |> fill_in("Name", with: "Proxy")
      |> assert_has("#selected", text: "This filter selects", timeout: 10_000)
      |> click_button("Save")
      |> assert_has("h1", text: "Proxy")

    assert %{success: 1} = Oban.drain_queue(queue: :default)
    assert {200, urls} = session |> shown_address() |> pull()
    assert @malware in urls

    session
    |> click_link("Search")
    |> look_up(@malware)
    |> click_link("hxxp://154[.]23[.]110[.]237:30116/[.]i")
    |> assert_has("#source-reports", text: "URLhaus")
    |> assert_has("#on-blocklists a", text: "Proxy")
  end
end
