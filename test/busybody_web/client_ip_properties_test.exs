defmodule BusybodyWeb.ClientIpPropertiesTest do
  # Not async: the trusted proxies are a global setting.
  use ExUnit.Case, async: false
  use ExUnitProperties

  import Busybody.Generators

  alias BusybodyWeb.ClientIp

  @moduletag :property

  setup do
    proxies = Application.fetch_env!(:busybody, :trusted_proxies)
    on_exit(fn -> Application.put_env(:busybody, :trusted_proxies, proxies) end)
  end

  property "the client is the peer, or for a trusted peer the last forwarded address that is no proxy" do
    check all proxies <- list_of(proxy(), max_length: 4),
              peer <- address(proxies),
              chain <- list_of(entry(proxies), max_length: 6),
              pieces <- integer(1..3),
              max_runs: runs(:pure) do
      Application.put_env(:busybody, :trusted_proxies, Enum.map(proxies, &elem(&1, 1)))
      assert ClientIp.check!() == :ok

      assert ClientIp.from(peer, headers(chain, pieces)) == expected(peer, chain, proxies)
    end
  end

  # Found by the property above. `BusybodyWeb.ip_text/1` uses `:inet.ntoa/1`, which writes a
  # link-local address whose second word is not zero with a zone ("fe80::1%01"), and no network
  # holds that text. Fails until `ip_text/1` writes the address without a zone.
  test "a link-local peer inside a trusted network is trusted" do
    Application.put_env(:busybody, :trusted_proxies, ["fe80:1::/32"])
    peer = {0xFE80, 1, 0, 0, 0, 0, 0, 1}
    assert ClientIp.from(peer, [{"x-forwarded-for", "93.184.216.34"}]) == {93, 184, 216, 34}
  end

  property "a trusted proxy that is no address or network stops the start" do
    check all proxies <- list_of(proxy(), max_length: 3),
              bad <-
                member_of([
                  "",
                  "proxy",
                  "10.0.0.0/33",
                  "10.0.0.1/",
                  "::/129",
                  "evil.example",
                  "1.2.3.4:80",
                  "1.2.3.4 "
                ]),
              at <- integer(0..length(proxies)),
              max_runs: runs(:pure) do
      Application.put_env(
        :busybody,
        :trusted_proxies,
        proxies |> Enum.map(&elem(&1, 1)) |> List.insert_at(at, bad)
      )

      assert_raise ArgumentError, fn -> ClientIp.check!() end
    end
  end

  # The model: the last entry that is an address outside every proxy; a malformed entry, or
  # none left, gives the peer.
  defp expected(peer, chain, proxies) do
    if trusted?(peer, proxies), do: last_client(peer, chain, proxies), else: peer
  end

  defp last_client(peer, chain, proxies) do
    chain
    |> Enum.reverse()
    |> Enum.reduce_while(peer, fn
      {:garbage, _text}, peer -> {:halt, peer}
      {ip, _text}, peer -> if trusted?(ip, proxies), do: {:cont, peer}, else: {:halt, ip}
    end)
  end

  defp trusted?(ip, proxies) do
    ip = unmap(ip)

    Enum.any?(proxies, fn {{network, prefix}, _text} ->
      covers?({network, prefix}, {ip, size(ip)})
    end)
  end

  defp size(ip), do: if(tuple_size(ip) == 4, do: 32, else: 128)

  # An IPv4-mapped IPv6 address is its IPv4 address.
  defp unmap({0, 0, 0, 0, 0, 0xFFFF, high, low}),
    do: {div(high, 256), rem(high, 256), div(low, 256), rem(low, 256)}

  defp unmap(ip), do: ip

  # `{{network, prefix}, text}`: one address or a network, of IPv4 or IPv6, or an address written
  # as IPv4-mapped IPv6.
  defp proxy do
    one_of([
      map(ipv4_tuple(:any), &{{&1, 32}, text(&1)}),
      map(ipv6_tuple(:public), &{{&1, 128}, text(&1)}),
      map(cidr(:ipv4, 8..32), fn {ip, prefix} -> {{ip, prefix}, "#{text(ip)}/#{prefix}"} end),
      map(
        filter(cidr(:ipv6, 16..128), &(unmap(elem(&1, 0)) == elem(&1, 0))),
        fn {ip, prefix} -> {{ip, prefix}, "#{text(ip)}/#{prefix}"} end
      ),
      map(ipv4_tuple(:any), &{{&1, 32}, "::ffff:" <> text(&1)})
    ])
  end

  # Often inside a proxy, in either family's spelling.
  defp address([]), do: one_of([ipv4_tuple(:any), ipv6_tuple(:any)])

  defp address(proxies) do
    inside =
      gen all {{network, prefix}, _text} <- member_of(proxies),
              bits <- integer(0..0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
              mapped? <- boolean() do
        ip = host(network, prefix, bits)
        if mapped? and tuple_size(ip) == 4, do: mapped(ip), else: ip
      end

    one_of([inside, address([])])
  end

  defp host(network, prefix, bits) do
    size = size(network)
    word = if size == 32, do: 8, else: 16
    host_bits = size - prefix
    base = network |> Tuple.to_list() |> Enum.reduce(0, &(Bitwise.bsl(&2, word) + &1))
    int = base + rem(bits, Bitwise.bsl(1, host_bits))
    count = div(size, word)

    List.to_tuple(
      for index <- (count - 1)..0//-1,
          do: int |> Bitwise.bsr(index * word) |> Bitwise.band(Bitwise.bsl(1, word) - 1)
    )
  end

  defp mapped({a, b, c, d}), do: {0, 0, 0, 0, 0, 0xFFFF, a * 256 + b, c * 256 + d}

  defp entry(proxies) do
    frequency([
      {6, bind(address(proxies), fn ip -> map(spelling(ip), &{ip, &1}) end)},
      {1,
       map(
         member_of([
           "",
           "unknown",
           "1.2.3",
           "1.2.3.4.5",
           "[::1]",
           "::1%eth0",
           "10.0.0.1:80",
           "999.1.1.1",
           String.duplicate("9", 5_000),
           "a\u0000b",
           "_hidden"
         ]),
         &{:garbage, &1}
       )}
    ])
  end

  defp spelling(ip),
    do: bind(ip_text(ip), fn text -> map(member_of(["", " ", "  "]), &(&1 <> text <> &1)) end)

  # Not `:inet.ntoa/1`, which writes some link-local addresses with a zone.
  defp text({_, _, _, _} = ip), do: ip |> Tuple.to_list() |> Enum.join(".")
  defp text(ip), do: ip |> Tuple.to_list() |> Enum.map_join(":", &Integer.to_string(&1, 16))

  # The chain in one header or split over several, as proxies may send it.
  defp headers([], _pieces), do: [{"accept", "*/*"}]

  defp headers(chain, pieces) do
    texts = Enum.map(chain, &elem(&1, 1))
    size = max(div(length(texts) + pieces - 1, pieces), 1)

    [{"accept", "*/*"}] ++
      for(piece <- Enum.chunk_every(texts, size), do: {"x-forwarded-for", Enum.join(piece, ",")})
  end
end
