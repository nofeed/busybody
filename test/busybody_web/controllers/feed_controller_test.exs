defmodule BusybodyWeb.FeedControllerTest do
  # Not async: a test keeps its rows locked until it ends, and others store the same addresses.
  use BusybodyWeb.ConnCase, async: false
  use Mimic

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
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

  defp fetch(conn, blocklist, format, token) do
    compute(blocklist)
    pull(conn, blocklist, format, token)
  end

  defp pull(conn, blocklist, format, token),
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
    compute(blocklist)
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

  test "a list that was never computed asks the client to come back", context do
    conn = pull(context.conn, context.blocklist, "txt", context.token)
    assert response(conn, 503) == "Try again later"
    assert get_resp_header(conn, "retry-after") == ["60"]
    assert get_resp_header(conn, "etag") == []
  end

  test "a value that a person removes changes the list at once", context do
    %{conn: conn, scope: scope, blocklist: blocklist, token: token} = context
    before = for format <- ["txt", "csv"], do: fetch(conn, blocklist, format, token)
    Intel.mark_false_positive(scope, Repo.get_by!(Intel.Observable, value: "8.8.8.8"))
    later = for format <- ["txt", "csv"], do: pull(conn, blocklist, format, token)

    assert Enum.map(later, &response(&1, 200)) == [
             "",
             "value,type,score,last_seen,expires_at\r\n"
           ]

    tags = Enum.map(before ++ later, &get_resp_header(&1, "etag"))
    assert tags == Enum.uniq(tags)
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
      with_log(fn -> without_database(fn -> pull(conn, blocklist, "txt", token) end) end)

    assert log =~ "A blocklist pull raised DBConnection.ConnectionError at Busybody"
    refute log =~ token
    assert response(conn, 503) == "Try again later"
    assert get_resp_header(conn, "retry-after") == ["60"]
  end

  test "says it is unavailable when the database goes before the first row", context do
    %{conn: conn, blocklist: blocklist, token: token} = context

    stub(Blocklists, :page, fn _blocklist, nil, _read_at ->
      raise DBConnection.ConnectionError, "gone"
    end)

    {conn, log} = with_log(fn -> fetch(conn, blocklist, "txt", token) end)
    assert log =~ "A blocklist pull raised DBConnection.ConnectionError at "
    assert response(conn, 503) == "Try again later"
    assert get_resp_header(conn, "etag") == []
  end

  describe "over a real connection" do
    setup :set_mimic_global

    setup %{scope: scope, blocklist: blocklist} do
      values = for a <- 0..99, b <- 1..100, do: %{type: :ipv4, value: "9.9.#{a}.#{b}"}
      :ok = Blocklists.put_entries(scope, blocklist, :include, values)
      compute(blocklist)

      server =
        start_supervised!(
          {Bandit, plug: BusybodyWeb.Endpoint, port: 0, ip: :loopback, startup_log: false},
          id: :server
        )

      {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
      %{port: port}
    end

    defp connect_to(port, blocklist, token) do
      {:ok, socket} = :gen_tcp.connect(:localhost, port, [:binary, active: false, recbuf: 4_096])

      :ok =
        :gen_tcp.send(
          socket,
          "GET /feeds/#{blocklist.slug}.csv?token=#{token} HTTP/1.1\r\nhost: localhost\r\n\r\n"
        )

      socket
    end

    test "ten clients that stop reading leave the others the database", context do
      %{conn: conn, blocklist: blocklist, token: token, port: port} = context
      sockets = for _ <- 1..10, do: connect_to(port, blocklist, token)
      for socket <- sockets, do: assert({:ok, "HTTP/1.1 200" <> _} = :gen_tcp.recv(socket, 0))

      assert conn |> get(~p"/healthz") |> response(200) == "ok"
      assert conn |> get(~p"/users/log-in") |> html_response(200)
    end

    test "a list that breaks halfway is a failed download, not a short list", context do
      %{blocklist: blocklist, token: token, port: port} = context

      # Sorts last, and cannot be read: by then the first rows have been sent.
      Repo.query!("UPDATE blocklist_rows SET type = 'zzz', ip = NULL WHERE value = '9.9.0.1'")

      {received, log} =
        with_log(fn ->
          received = port |> connect_to(blocklist, token) |> read_all("")
          :ok = stop_supervised!(:server)
          received
        end)

      assert log =~ "Crashed: "
      refute log =~ token
      assert received =~ "HTTP/1.1 200"
      assert received =~ ~s("9.9.0.2")
      refute String.ends_with?(received, "0\r\n\r\n")
    end

    test "a pull that takes too long is an error for the client", context do
      %{blocklist: blocklist, token: token, port: port} = context
      url = "http://localhost:#{port}/feeds/#{blocklist.slug}.txt?token=#{token}"
      assert %{status: 200} = Req.get!(url, retry: false)

      stub(Blocklists, :page, fn blocklist, last, read_at ->
        read_at = if last, do: DateTime.add(read_at, -10, :minute), else: read_at
        call_original(Blocklists, :page, [blocklist, last, read_at])
      end)

      {result, log} = with_log(fn -> Req.get(url, retry: false) end)
      assert {:error, %{__exception__: true}} = result
      refute log =~ token
    end
  end

  defp read_all(socket, received) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, data} -> read_all(socket, received <> data)
      {:error, :closed} -> received
    end
  end
end
