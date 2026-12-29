defmodule BusybodyWeb.FeedControllerTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.DataCase, only: [pull_from: 1]
  import Busybody.SourcesFixtures
  import ExUnit.CaptureLog

  alias Busybody.{Blocklists, Intel, Repo}

  setup do
    scope = user_scope_fixture()

    {blocklist, token} =
      blocklist_fixture(scope, %{types: [:ipv4, :url], min_score: 0, verdicts: [:malicious]})

    ingest("8.8.8.8")
    %{scope: scope, blocklist: blocklist, token: token}
  end

  defp ingest(value, type \\ :ipv4) do
    entry = %{type: type, value: value, raw: %{}, last_seen: ~U[2099-01-01 00:00:00.000000Z]}
    Intel.ingest(source_fixture(%{confidence: 90}), [entry], ~U[2099-01-01 00:00:00.000000Z])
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

  test "CSV values cannot start a formula", %{conn: conn, scope: scope} do
    {blocklist, token} = blocklist_fixture(scope, %{types: [:email]})

    :ok =
      Blocklists.put_entries(scope, blocklist, :include, [%{type: :email, value: "=1+1@evil.com"}])

    assert conn |> fetch(blocklist, "csv", token) |> response(200) =~ ~s("'=1+1@evil.com",email)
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

  test "the tag is the digest of the rows it came with", context do
    %{conn: conn, scope: scope, blocklist: blocklist, token: token} = context
    md5 = &(:crypto.hash(:md5, &1) |> Base.encode16(case: :lower))

    ingest("9.9.9.9")
    response = fetch(conn, blocklist, "txt", token)
    assert response(response, 200) == "8.8.8.8\n9.9.9.9\n"
    assert get_resp_header(response, "etag") == [~s("#{md5.(md5.("8.8.8.8\n9.9.9.9"))}")]

    {:ok, empty} = Blocklists.update(scope, blocklist, %{types: [:domain]})
    response = fetch(conn, empty, "txt", token)
    assert response(response, 200) == ""
    assert get_resp_header(response, "etag") == [~s("#{md5.("")}")]
  end

  test "the tag of a long list changes with any of its rows", context do
    %{conn: conn, scope: scope} = context
    {blocklist, token} = blocklist_fixture(scope, %{types: [], verdicts: []})
    values = for a <- 0..9, b <- 0..249, do: %{type: :ipv4, value: "45.1.#{a}.#{b}"}
    :ok = Blocklists.put_entries(scope, blocklist, :include, values)
    tag = fn -> conn |> fetch(blocklist, "txt", token) |> get_resp_header("etag") end

    tags =
      for value <- ["45.1.0.0", "45.1.5.0", "45.1.9.249"] do
        Repo.query!("DELETE FROM blocklist_entries WHERE value = $1", [value])
        tag.()
      end

    assert tag.() == List.last(tags)
    assert tags == Enum.uniq(tags)
  end

  test "remembers who fetched it", %{conn: conn, scope: scope, blocklist: blocklist, token: token} do
    for agent <- ["FortiGate/7.4", "FortiGate/7.4", "curl/8.4"],
        do: conn |> put_req_header("user-agent", agent) |> fetch(blocklist, "txt", token)

    assert ["curl/8.4", "FortiGate/7.4"] =
             Enum.map(Blocklists.get!(scope, "#{blocklist.id}").pulls, & &1.user_agent)
  end

  test "tells clients apart by address, and sends no referrer", context do
    %{conn: conn, scope: scope, blocklist: blocklist, token: token} = context

    for ip <- [{9, 9, 9, 1}, {9, 9, 9, 2}],
        do: fetch(%{conn | remote_ip: ip}, blocklist, "txt", token)

    pulls = Blocklists.get!(scope, "#{blocklist.id}").pulls
    assert pulls |> Enum.map(& &1.ip) |> Enum.sort() == ["9.9.9.1", "9.9.9.2"]

    conn = fetch(conn, blocklist, "txt", token)
    assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]
  end

  test "allows one address 60 pulls of a list a minute", context do
    %{conn: conn, blocklist: blocklist, token: token} = context
    started = System.monotonic_time(:second)
    for _ <- 1..60, do: assert(conn |> fetch(blocklist, "txt", token) |> response(200))

    conn = fetch(conn, blocklist, "txt", token)
    taken = System.monotonic_time(:second) - started
    assert response(conn, 429) == "Too many requests"
    assert [wait] = get_resp_header(conn, "retry-after")
    assert String.to_integer(wait) in (59 - taken)..60

    assert %{context.conn | remote_ip: {9, 9, 9, 9}}
           |> fetch(blocklist, "txt", token)
           |> response(200)
  end

  test "refuses one address 60 times a minute, whatever it asks for", context do
    %{conn: conn, blocklist: blocklist, token: token} = context

    for n <- 1..59,
        do: assert(conn |> get(~p"/feeds/#{"list-#{n}.txt"}?token=wrong") |> response(401))

    assert conn |> fetch(blocklist, "txt", "wrong") |> response(401)
    assert conn |> fetch(blocklist, "txt", "wrong") |> response(429)
    assert conn |> get(~p"/feeds/another.txt?token=wrong") |> response(429)
    assert Repo.aggregate("attempts", :count) == 60

    assert conn |> fetch(blocklist, "txt", token) |> response(200)
  end

  test "an address that no list can have is not found, and not counted", %{conn: conn} do
    for file <- ["a%00.txt", "#{String.duplicate("a", 6_000)}.txt", "A.txt", "a.b.txt", "a.exe"],
        do: assert(conn |> get("/feeds/#{file}?token=wrong") |> response(404))

    assert Repo.aggregate("attempts", :count) == 0
  end

  test "serves a client whose name is not text", context do
    %{conn: conn, blocklist: blocklist, token: token} = context
    conn = put_req_header(conn, "user-agent", "firewall " <> <<255>>)
    assert conn |> fetch(blocklist, "txt", token) |> response(200)
    assert [%{user_agent: "firewall \uFFFD"}] = Repo.preload(blocklist, :pulls).pulls
  end

  test "serves 30,000 values", %{conn: conn, scope: scope} do
    {blocklist, token} = blocklist_fixture(scope, %{types: [], verdicts: []})
    values = for a <- 0..119, b <- 1..250, do: %{type: :ipv4, value: "45.1.#{a}.#{b}"}
    :ok = Blocklists.put_entries(scope, blocklist, :include, values)

    for {format, lines} <- [{"txt", 30_000}, {"csv", 30_001}] do
      body = conn |> fetch(blocklist, format, token) |> response(200)
      assert length(String.split(body, "\n", trim: true)) == lines
    end
  end

  test "says it is unavailable when the database is down", context do
    %{conn: conn, blocklist: blocklist, token: token} = context

    {conn, log} =
      with_log(fn -> without_database(fn -> fetch(conn, blocklist, "txt", token) end) end)

    assert log =~ "A blocklist pull raised DBConnection.ConnectionError at Busybody."
    refute log =~ token
    assert response(conn, 503) == "Try again later"
    assert get_resp_header(conn, "retry-after") == ["60"]
  end

  test "ten slow clients leave /healthz and the pages their connections", context do
    %{conn: conn, blocklist: blocklist} = context
    pull_from(Busybody.PullPool)
    test = self()

    for n <- 1..10 do
      start_supervised!(
        {Task,
         fn ->
           Blocklists.reduce_while(blocklist, :txt, DateTime.utc_now(), nil, fn _event, nil ->
             send(test, :reading)
             Process.sleep(:infinity)
           end)
         end},
        id: n
      )
    end

    for _ <- 1..5, do: assert_receive(:reading)
    refute_receive :reading

    assert conn |> get(~p"/healthz") |> response(200) == "ok"
    assert conn |> get(~p"/users/log-in") |> html_response(200)
  end

  test "asks a client to come back when other pulls keep every connection", context do
    %{conn: conn, blocklist: blocklist, token: token} = context
    pull_from(pool_without_connections())

    {conn, log} = with_log(fn -> fetch(conn, blocklist, "txt", token) end)

    assert log =~ "A blocklist pull raised DBConnection.ConnectionError at "
    refute log =~ token
    assert response(conn, 503) == "Try again later"
    assert get_resp_header(conn, "retry-after") == ["60"]
  end

  test "a list that breaks halfway is a failed download, not a short list", context do
    %{scope: scope, blocklist: blocklist, token: token} = context
    values = for n <- 1..600, do: %{type: :ipv4, value: "9.9.#{div(n, 256)}.#{rem(n, 256)}"}
    :ok = Blocklists.put_entries(scope, blocklist, :include, values)

    # Sorts last, and cannot be read: by then the first rows have been sent.
    Repo.query!("UPDATE blocklist_entries SET type = 'zzz', ip = NULL WHERE value = '9.9.0.1'")

    server =
      start_supervised!(
        {Bandit, plug: BusybodyWeb.Endpoint, port: 0, ip: :loopback, startup_log: false},
        id: :server
      )

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    {:ok, socket} = :gen_tcp.connect(:localhost, port, [:binary, active: false])

    :ok =
      :gen_tcp.send(
        socket,
        "GET /feeds/#{blocklist.slug}.txt?token=#{token} HTTP/1.1\r\nhost: localhost\r\n\r\n"
      )

    {received, log} =
      with_log(fn ->
        received = read_all(socket, "")
        :ok = stop_supervised!(:server)
        received
      end)

    assert log =~ "Crashed: "
    refute log =~ token
    assert received =~ "HTTP/1.1 200"
    assert received =~ "9.9.0.2\n"
    refute String.ends_with?(received, "0\r\n\r\n")
  end

  defp read_all(socket, received) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, data} -> read_all(socket, received <> data)
      {:error, :closed} -> received
    end
  end
end
