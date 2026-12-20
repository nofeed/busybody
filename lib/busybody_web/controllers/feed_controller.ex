defmodule BusybodyWeb.FeedController do
  @moduledoc """
  Serves blocklists to firewalls, as `/feeds/:slug.txt` or `/feeds/:slug.csv`.

  The token comes in the `token` parameter or as a bearer token, since not every firewall can send
  headers.
  """

  use BusybodyWeb, :controller

  alias Busybody.Blocklists

  def show(conn, %{"file" => file} = params) do
    with {:ok, slug, format} <- parse(file),
         {:ok, token} <- token(conn, params),
         {:ok, blocklist} <- Blocklists.authenticate(slug, token) do
      now = DateTime.utc_now()
      user_agent = conn |> get_req_header("user-agent") |> List.first("unknown")
      Blocklists.record_pull(blocklist, user_agent, now)
      send_list(conn, blocklist, format, now)
    else
      {:error, :not_found} -> conn |> put_status(404) |> text("Not found")
      {:error, :unauthorized} -> unauthorized(conn)
    end
  end

  defp parse(file) do
    case String.split(file, ".") do
      [slug, "txt"] -> {:ok, slug, :txt}
      [slug, "csv"] -> {:ok, slug, :csv}
      _ -> {:error, :not_found}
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

  defp send_list(conn, blocklist, format, now) do
    %{digest: digest, changed_at: changed_at} = Blocklists.version(blocklist, format, now)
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
      do: send_resp(conn, 304, ""),
      else:
        conn |> put_content_type(format) |> send_chunked(200) |> send_rows(blocklist, format, now)
  end

  defp send_rows(conn, blocklist, format, now) do
    {_, conn} = send_chunk(conn, header(format))

    Blocklists.reduce_while(blocklist, now, conn, fn rows, conn ->
      send_chunk(conn, Enum.map(rows, &line(format, &1)))
    end)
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
    value = [?", String.replace(row.value, ~s("), ~s("")), ?"]
    score = if row.score, do: Integer.to_string(row.score), else: ""
    type = Atom.to_string(row.type)

    Enum.intersperse([value, type, score, time(row.last_seen), time(row.expires_at)], ?,) ++
      ["\r\n"]
  end

  defp time(nil), do: ""
  defp time(time), do: DateTime.to_iso8601(time)
end
