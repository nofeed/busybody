defmodule BusybodyWeb.FeedControllerTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.SourcesFixtures

  alias Busybody.{Blocklists, Intel}

  setup do
    scope = user_scope_fixture()

    {blocklist, token} =
      blocklist_fixture(scope, %{types: [:ipv4, :url], min_score: 0, verdicts: [:malicious]})

    ingest("8.8.8.8")
    %{scope: scope, blocklist: blocklist, token: token}
  end

  defp ingest(value, type \\ :ipv4) do
    entry = %{type: type, value: value, raw: %{}, last_seen: ~U[2099-01-01 00:00:00.000000Z]}
    Intel.ingest(source_fixture(%{confidence: 90}), [entry], DateTime.utc_now())
  end

  defp fetch(conn, blocklist, format, token),
    do: get(conn, ~p"/feeds/#{"#{blocklist.slug}.#{format}"}?#{%{token: token}}")

  test "serves plain text, one value per line", %{conn: conn, blocklist: blocklist, token: token} do
    ingest("9.9.9.9")
    conn = fetch(conn, blocklist, "txt", token)

    assert response(conn, 200) == "8.8.8.8\n9.9.9.9\n"
    assert ["text/plain" <> _] = get_resp_header(conn, "content-type")
    assert get_resp_header(conn, "set-cookie") == []
  end

  test "serves CSV", %{conn: conn, blocklist: blocklist, token: token} do
    ingest(~s(http://evil.com/a,"b"), :url)

    assert [
             "value,type,score,last_seen,expires_at",
             ~s("8.8.8.8",ipv4,90,2099-01-01T00:00:00.000000Z,2099-01-31T00:00:00.000000Z),
             ~s("http://evil.com/a,""b""",url,90,) <> _,
             ""
           ] = conn |> fetch(blocklist, "csv", token) |> response(200) |> String.split("\r\n")
  end

  test "an empty list is still a list", %{conn: conn, scope: scope} do
    {blocklist, token} = blocklist_fixture(scope, %{types: [:md5]})
    assert conn |> fetch(blocklist, "txt", token) |> response(200) == ""
  end

  test "accepts a bearer token", %{conn: conn, blocklist: blocklist, token: token} do
    conn = put_req_header(conn, "authorization", "Bearer " <> token)
    assert conn |> get(~p"/feeds/#{blocklist.slug <> ".txt"}") |> response(200) == "8.8.8.8\n"
  end

  test "refuses a wrong, missing or malformed token, and an unknown list", context do
    %{conn: conn, blocklist: blocklist, token: token} = context
    path = "/feeds/#{blocklist.slug}.txt"

    for path <- [path, path <> "?token=x", path <> "?token[]=x", "/feeds/no.txt?token=#{token}"],
        do: assert(conn |> get(path) |> response(401) == "Wrong address or token")

    assert Blocklists.get!(context.scope, "#{blocklist.id}").pulls == []
  end

  test "other formats do not exist", %{conn: conn, blocklist: blocklist, token: token} do
    assert conn |> fetch(blocklist, "json", token) |> response(404)
    assert conn |> get("/feeds/#{blocklist.slug}") |> response(404)
  end

  test "says when nothing has changed", %{conn: conn, blocklist: blocklist, token: token} do
    first = fetch(conn, blocklist, "txt", token)
    [etag] = get_resp_header(first, "etag")
    assert [_] = get_resp_header(first, "last-modified")

    again = conn |> put_req_header("if-none-match", ~s("other", W/#{etag}))
    assert again |> fetch(blocklist, "txt", token) |> response(304) == ""

    ingest("9.9.9.9")
    changed = fetch(again, blocklist, "txt", token)
    assert response(changed, 200) == "8.8.8.8\n9.9.9.9\n"
    assert get_resp_header(changed, "etag") != [etag]
  end

  test "remembers who fetched it", %{conn: conn, scope: scope, blocklist: blocklist, token: token} do
    for agent <- ["FortiGate/7.4", "FortiGate/7.4", "curl/8.4"],
        do: conn |> put_req_header("user-agent", agent) |> fetch(blocklist, "txt", token)

    assert ["curl/8.4", "FortiGate/7.4"] =
             Enum.map(Blocklists.get!(scope, "#{blocklist.id}").pulls, & &1.user_agent)
  end
end
