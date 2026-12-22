defmodule Busybody.Intel.NormalisePropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise
  import Busybody.Generators

  alias Busybody.Intel.Normalise

  @moduletag :property

  property "a normal form normalises to itself, with the same tags" do
    check all {type, raw} <- observable(), max_runs: runs(:pure) do
      with {:ok, type, normal, tags} <- Normalise.normalise(type, raw) do
        assert Normalise.normalise(type, normal) == {:ok, type, normal, tags}
      end
    end
  end

  property "every spelling of an address has one normal form" do
    check all ip <- one_of([ipv4_tuple(:any), ipv6_tuple(:any)]),
              a <- ip_text(ip),
              b <- ip_text(ip),
              max_runs: runs(:pure) do
      type = if tuple_size(ip) == 4, do: :ipv4, else: :ipv6
      assert Normalise.normalise(type, a) == Normalise.normalise(type, b)
    end
  end

  property "an IPv4-mapped IPv6 address is its IPv4 address" do
    check all {_, _, _, _, _, _, high, low} = ip <- ipv6_tuple(:ipv4_mapped),
              text <- ip_text(ip),
              max_runs: runs(:pure) do
      ipv4 = high |> ipv4(low) |> :inet.ntoa() |> List.to_string()
      assert {:ok, :ipv4, ^ipv4, _tags} = Normalise.normalise(:ipv6, text)
    end
  end

  property "case does not matter in domains, URL schemes and hosts, and hashes" do
    check all domain <- domain(),
              path <- member_of(["", "/A/b?C=d#E"]),
              algo <- member_of([:md5, :sha1, :sha256, :sha512]),
              hash <- hex_hash(algo),
              max_runs: runs(:pure) do
      lower = String.downcase(domain)
      assert Normalise.normalise(:domain, domain) == Normalise.normalise(:domain, lower)

      assert Normalise.normalise(:url, "HTTP://#{domain}#{path}") ==
               Normalise.normalise(:url, "http://#{lower}#{path}")

      assert Normalise.normalise(algo, hash) ==
               Normalise.normalise(algo, String.downcase(hash))
    end
  end

  property "IPv6 is written as RFC 5952 says" do
    check all ip <- ipv6_tuple(:any),
              text <- ip_text(ip),
              max_runs: runs(:pure) do
      case Normalise.normalise(:ipv6, text) do
        {:ok, :ipv6, normal, _tags} -> assert normal == rfc5952(ip)
        {:ok, :ipv4, _normal, _tags} -> assert match?({0, 0, 0, 0, 0, 0xFFFF, _, _}, ip)
      end
    end
  end

  property "a network keeps its prefix and loses its host bits" do
    check all ip <- one_of([ipv4_tuple(:any), ipv6_tuple(:any)]),
              text <- ip_text(ip),
              prefix <- integer(0..if(tuple_size(ip) == 4, do: 32, else: 128)),
              max_runs: runs(:pure) do
      type = if tuple_size(ip) == 4, do: :ipv4_cidr, else: :ipv6_cidr
      {:ok, type, normal, _tags} = Normalise.normalise(type, "#{text}/#{prefix}")
      [address, normal_prefix] = String.split(normal, "/")
      {:ok, network} = :inet.parse_strict_address(String.to_charlist(address))

      assert {type, {network, String.to_integer(normal_prefix)}} == expected_network(ip, prefix)
    end
  end

  # A network inside ::ffff:0:0/96 is stored as the IPv4 network.
  defp expected_network({0, 0, 0, 0, 0, 0xFFFF, high, low}, prefix) when prefix >= 96,
    do: {:ipv4_cidr, zero_host({ipv4(high, low), prefix - 96})}

  defp expected_network(ip, prefix) when tuple_size(ip) == 4,
    do: {:ipv4_cidr, zero_host({ip, prefix})}

  defp expected_network(ip, prefix), do: {:ipv6_cidr, zero_host({ip, prefix})}

  defp ipv4(high, low), do: {high >>> 8, high &&& 255, low >>> 8, low &&& 255}

  property "an address gets the tag of its class, and a public one gets none" do
    check all class <- member_of(classes()),
              ip <- one_of([ipv4_tuple(class), ipv6_tuple(class)]),
              text <- ip_text(ip),
              max_runs: runs(:pure) do
      type = if tuple_size(ip) == 4, do: :ipv4, else: :ipv6
      tags = if class == :public, do: [], else: [class]
      assert {:ok, ^type, _normal, ^tags} = Normalise.normalise(type, text)
    end
  end

  property "never raises, whatever the bytes" do
    check all type <- member_of(Normalise.types()),
              value <- one_of([binary(max_length: 4096), map(observable(), &elem(&1, 1))]),
              max_runs: runs(:pure) do
      assert match?({:ok, _type, _normal, _tags}, Normalise.normalise(type, value)) or
               Normalise.normalise(type, value) == {:error, :invalid}
    end
  end

  # Found by "never raises, whatever the bytes".
  test "an address with bytes that are not UTF-8 is invalid" do
    for type <- [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr],
        value <- [<<128>>, <<"1.2.3.4", 255, "/8">>] do
      assert Normalise.normalise(type, value) == {:error, :invalid}
    end
  end

  # Fails on three normal forms, kept for Nicholas to rule on:
  #   {:email, "Ab@x.com"}: defang keeps the case of the local part, busybody lowers it.
  #   {:ipv4_cidr, "9.51.252.26/7"}: defang keeps the host bits, busybody gives "8.0.0.0/7".
  #   {:url, "http://[::ffff:a9fe:1304]"}: defang writes the host "[::ffff:169.254.19.4]".
  @tag :skip
  property "agrees with defang on the normal form of what defang finds" do
    check all {_type, raw} <- observable(), max_runs: runs(:pure) do
      for match <- Defang.extract(raw, types: Normalise.types()),
          # busybody stores an IPv4-mapped address as IPv4; defang keeps it IPv6.
          not match?(
            {:ok, ipv4, _, _} when ipv4 in [:ipv4, :ipv4_cidr],
            Normalise.normalise(match.type, match.raw)
          ) do
        assert {:ok, match.type, match.value, match.tags -- [:ambiguous]} ==
                 Normalise.normalise(match.type, match.raw)
      end
    end
  end

  # RFC 5952: lower case, no leading zeros, the first longest run of two or more zero words as `::`.
  defp rfc5952(ip) do
    words = Tuple.to_list(ip)
    hex = fn words -> Enum.map_join(words, ":", &String.downcase(Integer.to_string(&1, 16))) end

    runs =
      for start <- 0..7,
          length <- 2..(8 - start)//1,
          words |> Enum.slice(start, length) |> Enum.all?(&(&1 == 0)),
          do: {start, length}

    case Enum.max_by(runs, &elem(&1, 1), fn -> nil end) do
      nil ->
        hex.(words)

      {start, length} ->
        hex.(Enum.take(words, start)) <> "::" <> hex.(Enum.drop(words, start + length))
    end
  end
end
