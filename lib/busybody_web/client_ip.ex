defmodule BusybodyWeb.ClientIp do
  @moduledoc """
  The address of the client, for limits, lockouts and the audit log.

  A request from a proxy in the `:trusted_proxies` config (`BUSYBODY_TRUSTED_PROXIES`) has the
  client's address in `X-Forwarded-For`: the last one there that is not such a proxy, or the
  proxy's own address when an entry is malformed. From anyone else the header is ignored, and no
  proxy is trusted unless configured. Other headers, such as `Forwarded` and `X-Real-IP`, are never
  read, because a proxy passes them on from the client unchanged.
  """

  @behaviour Plug

  alias Busybody.Intel.Normalise

  @impl true
  def init(opts), do: opts

  @impl true
  def call(conn, _opts), do: %{conn | remote_ip: from(conn.remote_ip, conn.req_headers)}

  @spec from(:inet.ip_address(), [{String.t(), String.t()}]) :: :inet.ip_address()
  def from(peer, headers) do
    proxies = proxies()
    if proxy?(peer, proxies), do: forwarded_for(headers, proxies) || peer, else: peer
  end

  # Each proxy adds the address it got the request from at the end, so the client wrote whatever
  # comes before the last address that is not a trusted proxy. A malformed entry ends the search.
  defp forwarded_for(headers, proxies) do
    entries =
      for {"x-forwarded-for", value} <- headers, entry <- String.split(value, ","), do: entry

    entries
    |> Enum.reverse()
    |> Enum.reduce_while(nil, fn entry, nil -> client(entry, proxies) end)
  end

  defp client(entry, proxies) do
    case entry |> String.trim() |> String.to_charlist() |> :inet.parse_strict_address() do
      {:ok, ip} -> if proxy?(ip, proxies), do: {:cont, nil}, else: {:halt, ip}
      {:error, _malformed} -> {:halt, nil}
    end
  end

  defp proxy?(ip, proxies),
    do: Enum.any?(proxies, &Normalise.within?(BusybodyWeb.ip_text(ip), &1))

  @doc "Refuses to start with a trusted proxy that is not an address or a network."
  @spec check!() :: :ok
  def check! do
    for proxy <- proxies(), not match?({:ok, _ip, _value, _tags}, ip_or_network(proxy)) do
      raise ArgumentError, "trusted proxy #{inspect(proxy)} is not an IP address or network"
    end

    :ok
  end

  defp ip_or_network(proxy) do
    case Normalise.classify(proxy) do
      {:ok, type, _value, _tags} = ok when type in [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr] -> ok
      _other -> :error
    end
  end

  defp proxies, do: Application.fetch_env!(:busybody, :trusted_proxies)
end
