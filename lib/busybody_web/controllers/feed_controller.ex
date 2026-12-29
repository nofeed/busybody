defmodule BusybodyWeb.FeedController do
  @moduledoc """
  Serves blocklists to firewalls, as `/feeds/:slug.txt` or `/feeds/:slug.csv`.

  The token comes in the `token` parameter or as a bearer token, since not every firewall can send
  headers.
  """

  use BusybodyWeb, :controller

  alias Busybody.{Attempts, Blocklists, PrivateTask}
  alias Busybody.Blocklists.Blocklist

  def show(conn, %{"file" => file} = params) do
    now = DateTime.utc_now()

    with {:ok, slug, format} <- parse(file),
         {:ok, token} <- token(conn, params),
         {:ok, blocklist} <- prepare(conn, slug, token, now) do
      send_list(conn, blocklist, format, now)
    else
      {:error, :not_found} -> conn |> put_status(404) |> text("Not found")
      {:error, :unauthorized} -> unauthorized(conn)
      {:error, :unavailable} -> unavailable(conn)
      {:error, {:retry_after, seconds}} -> too_many_requests(conn, seconds)
    end
  end

  # Firewalls keep their last list when a fetch fails, but not when they get an empty one. One IP
  # address may pull each list 60 times a minute, and be refused 60 times, whatever it asks for.
  defp prepare(conn, slug, token, now) do
    ip = BusybodyWeb.ip_text(conn.remote_ip)

    case Blocklists.authenticate(slug, token) do
      {:ok, blocklist} ->
        with :ok <- Attempts.limit_ip("feed-ip:#{slug}", ip, 60, 60) do
          user_agent = conn |> get_req_header("user-agent") |> List.first("unknown")
          Blocklists.record_pull(blocklist, user_agent, ip, now)
          {:ok, blocklist}
        end

      refused ->
        with :ok <- Attempts.limit_ip("feed-refused-ip", ip, 60, 60), do: refused
    end
  rescue
    error in DBConnection.ConnectionError ->
      PrivateTask.log("A blocklist pull", error, __STACKTRACE__)
      {:error, :unavailable}
  end

  defp too_many_requests(conn, seconds) do
    conn
    |> put_resp_header("retry-after", Integer.to_string(seconds))
    |> put_status(429)
    |> text("Too many requests")
  end

  defp unavailable(conn) do
    conn |> put_resp_header("retry-after", "60") |> put_status(503) |> text("Try again later")
  end

  defp parse(file) do
    with [slug, format] when format in ["txt", "csv"] <- String.split(file, "."),
         true <- Blocklist.slug?(slug) do
      {:ok, slug, String.to_existing_atom(format)}
    else
      _other -> {:error, :not_found}
    end
  end

  defp token(conn, params) do
    case {get_req_header(conn, "authorization"), params} do
      {["Bearer " <> token], _params} -> {:ok, token}
      {_none, %{"token" => token}} when is_binary(token) -> {:ok, token}
      _ -> {:error, :unauthorized}
    end
  end

  defp unauthorized(conn) do
    conn
    |> put_resp_header("www-authenticate", "Bearer")
    |> put_status(401)
    |> text("Wrong address or token")
  end

  # An error once the list has started must crash: the connection then closes before the end of the
  # list, and the client sees a failed transfer instead of a short list.
  defp send_list(conn, blocklist, format, now) do
    Blocklists.reduce_while(blocklist, format, now, conn, fn
      {:version, version}, conn -> start(conn, version, format)
      {:rows, rows}, conn -> send_chunk(conn, Enum.map(rows, &line(format, &1)))
    end)
  rescue
    error in DBConnection.ConnectionError ->
      # Only this one is certain to come before the list has started.
      if error.reason != :queue_timeout, do: reraise(error, __STACKTRACE__)
      PrivateTask.log("A blocklist pull", error, __STACKTRACE__)
      unavailable(conn)
  end

  defp start(conn, %{digest: digest, changed_at: changed_at}, format) do
    etag = ~s("#{digest}")

    conn =
      conn
      |> put_resp_header("etag", etag)
      |> put_resp_header(
        "last-modified",
        Calendar.strftime(changed_at, "%a, %d %b %Y %H:%M:%S GMT")
      )
      |> put_resp_header("cache-control", "private, no-cache")

    if etag in if_none_match(conn),
      do: {:halt, send_resp(conn, 304, "")},
      else: conn |> put_content_type(format) |> send_chunked(200) |> send_chunk(header(format))
  end

  # A client that hangs up ends the read.
  defp send_chunk(conn, data) do
    case chunk(conn, data) do
      {:ok, conn} -> {:cont, conn}
      {:error, _closed} -> {:halt, conn}
    end
  end

  # Proxies that compress mark the tag as weak.
  defp if_none_match(conn) do
    conn
    |> get_req_header("if-none-match")
    |> Enum.flat_map(&String.split(&1, ","))
    |> Enum.map(&(&1 |> String.trim() |> String.trim_leading("W/")))
  end

  defp put_content_type(conn, :txt), do: put_resp_content_type(conn, "text/plain")
  defp put_content_type(conn, :csv), do: put_resp_content_type(conn, "text/csv")

  defp header(:txt), do: ""
  defp header(:csv), do: "value,type,score,last_seen,expires_at\r\n"

  defp line(:txt, row), do: [row.value, ?\n]

  defp line(:csv, row) do
    value = [?", row.value |> inert() |> String.replace(~s("), ~s("")), ?"]
    score = if row.score, do: Integer.to_string(row.score), else: ""
    type = Atom.to_string(row.type)

    Enum.intersperse([value, type, score, time(row.last_seen), time(row.expires_at)], ?,) ++
      ["\r\n"]
  end

  # A spreadsheet would run a value that starts like a formula.
  defp inert(<<first, _::binary>> = value) when first in ~c"=+-@", do: "'" <> value
  defp inert(value), do: value

  defp time(nil), do: ""
  defp time(time), do: DateTime.to_iso8601(time)
end
