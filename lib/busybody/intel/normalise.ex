defmodule Busybody.Intel.Normalise do
  @moduledoc """
  The types of indicator, the one normal form of each value, and tags for addresses that are not
  on the public internet.

  An observable is identified by `(type, value)`, so everything that stores or looks up a value
  passes through `normalise/2` first. The forms are those of defang 0.1.1: RFC 5952 for IPv6, lower
  case for hosts and hashes. One difference: an IPv4-mapped IPv6 address is stored as the IPv4
  address. Tags only describe a value; each caller decides what to do with them.
  """

  @types [
    :ipv4,
    :ipv6,
    :ipv4_cidr,
    :ipv6_cidr,
    :domain,
    :url,
    :email,
    :md5,
    :sha1,
    :sha256,
    :sha512
  ]

  # Special-purpose address space, as the leading bits of the network, with the tags of defang.
  @special_ipv4 [
    {<<0>>, :reserved},
    {<<10>>, :private},
    {<<100, 1::2>>, :reserved},
    {<<127>>, :loopback},
    {<<169, 254>>, :link_local},
    {<<172, 1::4>>, :private},
    {<<192, 0, 0>>, :reserved},
    {<<192, 0, 2>>, :documentation},
    {<<192, 88, 99>>, :reserved},
    {<<192, 168>>, :private},
    {<<198, 9::7>>, :reserved},
    {<<198, 51, 100>>, :documentation},
    {<<203, 0, 113>>, :documentation},
    {<<14::4>>, :multicast},
    {<<15::4>>, :reserved}
  ]

  @special_ipv6 [
    {<<0::128>>, :reserved},
    {<<1::128>>, :loopback},
    {<<0x100::16, 0::48>>, :reserved},
    {<<0x2001::16, 2::16, 0::16>>, :reserved},
    {<<0x2001::16, 0x0DB8::16>>, :documentation},
    {<<0x3FFF::16, 0::4>>, :documentation},
    {<<0x7E::7>>, :private},
    {<<0x3FA::10>>, :link_local},
    {<<0xFF>>, :multicast}
  ]

  # The IPv4 address inside an IPv4-mapped address, and inside one of NAT64.
  @mapped <<0::80, 0xFFFF::16>>
  @nat64 <<0x64::16, 0xFF9B::16, 0::64>>

  @max_url 2_048
  @min_ipv6_prefix 32

  @type type ::
          :ipv4
          | :ipv6
          | :ipv4_cidr
          | :ipv6_cidr
          | :domain
          | :url
          | :email
          | :md5
          | :sha1
          | :sha256
          | :sha512
  @type tag :: :private | :loopback | :link_local | :documentation | :multicast | :reserved
  @type result :: {:ok, type(), String.t(), [tag()]} | {:error, :invalid}

  @spec types() :: [type()]
  def types, do: @types

  @spec tags() :: [tag()]
  def tags, do: [:private, :loopback, :link_local, :documentation, :multicast, :reserved]

  @doc """
  Returns the type, the normal form and the tags of a value given as the type. The type changes only
  for an IPv4-mapped IPv6 address, which is stored as IPv4.

      iex> Busybody.Intel.Normalise.normalise(:domain, "Evil.Example.COM.")
      {:ok, :domain, "evil.example.com", []}

      iex> Busybody.Intel.Normalise.normalise(:ipv4_cidr, "10.1.16.7/20")
      {:ok, :ipv4_cidr, "10.1.16.0/20", [:private]}

      iex> Busybody.Intel.Normalise.normalise(:ipv6, "::FFFF:127.0.0.1")
      {:ok, :ipv4, "127.0.0.1", [:loopback]}

      iex> Busybody.Intel.Normalise.normalise(:md5, "abc")
      {:error, :invalid}
  """
  @spec normalise(type(), String.t()) :: result()
  def normalise(type, value) when type in [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr] do
    with {:ok, bits} <- network(type, value) do
      {type, bits} = unmap(type, bits)
      {:ok, type, format(type, bits), tags(type, bits)}
    end
  end

  def normalise(:url, value) do
    with {:ok, url, host} <- url(value), do: {:ok, :url, url, host_tags(host)}
  end

  def normalise(type, value) when type in @types and is_binary(value) do
    with {:ok, normal} <- plain(type, value), do: {:ok, type, normal, []}
  end

  defp plain(:md5, <<hex::binary-size(32)>>), do: hex(hex)
  defp plain(:sha1, <<hex::binary-size(40)>>), do: hex(hex)
  defp plain(:sha256, <<hex::binary-size(64)>>), do: hex(hex)
  defp plain(:sha512, <<hex::binary-size(128)>>), do: hex(hex)

  defp plain(:domain, value) when byte_size(value) <= 254 do
    domain = value |> String.downcase(:ascii) |> String.trim_trailing(".")
    labels = String.split(domain, ".")

    if length(labels) > 1 and byte_size(domain) <= 253 and Enum.all?(labels, &label?/1) and
         not numeric?(List.last(labels)),
       do: {:ok, domain},
       else: {:error, :invalid}
  end

  defp plain(:email, value) do
    with [local, domain] when byte_size(local) in 1..64 <- String.split(value, "@"),
         true <- printable?(local),
         {:ok, domain} <- plain(:domain, domain) do
      {:ok, String.downcase(local, :ascii) <> "@" <> domain}
    else
      _ -> {:error, :invalid}
    end
  end

  defp plain(_type, _value), do: {:error, :invalid}

  # Longer values do not fit in an index of PostgreSQL.
  defp url(value) when byte_size(value) > @max_url, do: {:error, :invalid}

  # Not `URI.new/1`: malicious URLs often break the RFC, and must be kept as they were seen.
  defp url(value) do
    with {:ok, scheme, userinfo, host, port, rest} <- split_url(value),
         {:ok, host} <- url_host(host) do
      {:ok, scheme <> "://" <> userinfo <> host <> port <> rest, host}
    end
  end

  @doc """
  Finds the type of a value and normalises it.

      iex> Busybody.Intel.Normalise.classify("HTTP://Example.com/A")
      {:ok, :url, "http://example.com/A", []}
  """
  @spec classify(String.t()) :: result()
  def classify(value) do
    Enum.find_value(@types, {:error, :invalid}, fn type ->
      case normalise(type, value) do
        {:ok, _type, _normal, _tags} = ok -> ok
        {:error, :invalid} -> nil
      end
    end)
  end

  @doc """
  Whether an address lies in a network or is that address. An IPv4-mapped IPv6 address is its IPv4
  address. Anything that is not an address or a network gives false.

      iex> Busybody.Intel.Normalise.within?("::ffff:10.1.2.3", "10.0.0.0/8")
      true
  """
  @spec within?(String.t(), String.t()) :: boolean()
  def within?(address, network) do
    with {:ok, type, value, _tags} when type in [:ipv4, :ipv6] <- classify(address),
         {:ok, net_type, net_value, _tags} <- classify(network),
         true <-
           {type, net_type} in [ipv4: :ipv4, ipv4: :ipv4_cidr, ipv6: :ipv6, ipv6: :ipv6_cidr],
         {:ok, bits} <- network(type, value),
         {:ok, net} <- network(net_type, net_value) do
      overlap?(net, bits)
    else
      _other -> false
    end
  end

  @doc "Checks that a normalised network is not so large that one mistake blocks much of the internet."
  @spec check_size(type(), String.t(), min_ipv4_prefix :: 0..32) :: :ok | {:error, :too_large}
  def check_size(:ipv4_cidr, value, min_prefix), do: check_prefix(:ipv4_cidr, value, min_prefix)
  def check_size(:ipv6_cidr, value, _min), do: check_prefix(:ipv6_cidr, value, @min_ipv6_prefix)
  def check_size(type, _value, _min) when type in @types, do: :ok

  defp check_prefix(type, value, min_prefix) do
    {:ok, bits} = network(type, value)
    if bit_size(bits) < min_prefix, do: {:error, :too_large}, else: :ok
  end

  # A network has the tags of every special range it overlaps. Outside 2000::/3, an IPv6 address
  # without another tag is reserved: none of it is global unicast.
  defp tags(type, bits) when type in [:ipv4, :ipv4_cidr], do: special(@special_ipv4, bits)

  defp tags(_ipv6, <<@nat64::binary, ipv4::bitstring>> = bits) when bit_size(bits) == 128,
    do: tags(:ipv4, ipv4)

  defp tags(_ipv6, bits) do
    case special(@special_ipv6, bits) do
      [] -> if overlap?(<<1::3>>, bits), do: [], else: [:reserved]
      tags -> tags
    end
  end

  defp special(ranges, bits),
    do: for({range, tag} <- ranges, overlap?(range, bits), uniq: true, do: tag)

  defp host_tags("[" <> ipv6) do
    {:ok, _type, _ip, tags} = normalise(:ipv6, String.trim_trailing(ipv6, "]"))
    tags
  end

  defp host_tags(host) do
    case normalise(:ipv4, host) do
      {:ok, :ipv4, _ip, tags} -> tags
      {:error, :invalid} -> []
    end
  end

  defp unmap(:ipv6, <<@mapped::binary, ipv4::bitstring-size(32)>>), do: {:ipv4, ipv4}

  defp unmap(:ipv6_cidr, <<@mapped::binary, ipv4::bitstring>> = bits) when bit_size(bits) >= 96,
    do: {:ipv4_cidr, ipv4}

  defp unmap(type, bits), do: {type, bits}

  # Two networks overlap when the shorter prefix begins the longer one.
  defp overlap?(a, b) do
    size = min(bit_size(a), bit_size(b))
    <<a::bitstring-size(^size), _::bitstring>> = a
    match?(<<^a::bitstring-size(^size), _::bitstring>>, b)
  end

  # A network is its leading bits: 32 or 128 of them for a single address.
  defp network(:ipv4, value), do: address(value, 32)
  defp network(:ipv6, value), do: address(value, 128)
  defp network(:ipv4_cidr, value), do: cidr(value, 32)
  defp network(:ipv6_cidr, value), do: cidr(value, 128)

  defp cidr(value, size) do
    with [address, prefix] <- String.split(value, "/"),
         {length, ""} when length in 0..size//1 <- Integer.parse(prefix),
         {:ok, bits} <- address(address, size) do
      <<network::bitstring-size(^length), _::bitstring>> = bits
      {:ok, network}
    else
      _ -> {:error, :invalid}
    end
  end

  defp address(value, size) do
    case value |> :binary.bin_to_list() |> :inet.parse_strict_address() do
      {:ok, {a, b, c, d}} when size == 32 ->
        {:ok, <<a, b, c, d>>}

      {:ok, {a, b, c, d, e, f, g, h}} when size == 128 ->
        {:ok, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>}

      _ ->
        {:error, :invalid}
    end
  end

  defp format(:ipv4, <<a, b, c, d>>), do: ntoa({a, b, c, d})

  # RFC 5952: `:inet.ntoa/1` writes some addresses that start with zeros with an IPv4 address.
  defp format(:ipv6, <<_::128>> = bits) do
    groups = for <<group::16 <- bits>>, do: group

    {start, size} =
      0..7
      |> Enum.map(fn start ->
        {start, groups |> Enum.drop(start) |> Enum.take_while(&(&1 == 0)) |> length()}
      end)
      |> Enum.max_by(&elem(&1, 1))

    if size > 1,
      do:
        hex_groups(Enum.take(groups, start)) <>
          "::" <> hex_groups(Enum.drop(groups, start + size)),
      else: hex_groups(groups)
  end

  defp format(:ipv4_cidr, bits), do: format(:ipv4, pad(bits, 32)) <> "/#{bit_size(bits)}"
  defp format(:ipv6_cidr, bits), do: format(:ipv6, pad(bits, 128)) <> "/#{bit_size(bits)}"

  defp pad(bits, size), do: <<bits::bitstring, 0::size(size - bit_size(bits))>>

  defp ntoa(address), do: address |> :inet.ntoa() |> List.to_string()

  defp hex_groups(groups),
    do: Enum.map_join(groups, ":", &(&1 |> Integer.to_string(16) |> String.downcase(:ascii)))

  defp hex(value) do
    case Base.decode16(value, case: :mixed) do
      {:ok, _} -> {:ok, String.downcase(value, :ascii)}
      :error -> {:error, :invalid}
    end
  end

  defp label?(label) when byte_size(label) in 1..63 do
    not String.starts_with?(label, "-") and not String.ends_with?(label, "-") and
      for(<<char <- label>>, reduce: true, do: (ok -> ok and label_char?(char)))
  end

  defp label?(_label), do: false

  defp label_char?(char), do: char in ?a..?z or char in ?0..?9 or char in [?-, ?_]

  defp numeric?(label), do: match?({_, ""}, Integer.parse(label))

  defp split_url(value) do
    with [scheme, rest] <- String.split(value, "://", parts: 2),
         scheme = String.downcase(scheme, :ascii),
         true <- scheme in ["http", "https", "ftp"] and printable?(rest) do
      authority_size =
        case :binary.match(rest, ["/", "?", "#"]) do
          {at, _} -> at
          :nomatch -> byte_size(rest)
        end

      <<authority::binary-size(^authority_size), rest::binary>> = rest
      {userinfo, host_port} = split_userinfo(authority)

      with {:ok, host, port} <- split_port(host_port),
           do: {:ok, scheme, userinfo, host, port, rest}
    else
      _ -> {:error, :invalid}
    end
  end

  defp split_userinfo(authority) do
    case authority |> String.split("@") |> Enum.split(-1) do
      {[], [host]} -> {"", host}
      {userinfo, [host]} -> {Enum.join(userinfo, "@") <> "@", host}
    end
  end

  defp split_port("[" <> _ = host_port) do
    case String.split(host_port, "]", parts: 2) do
      [host, port] -> with_port(host <> "]", port)
      _ -> {:error, :invalid}
    end
  end

  defp split_port(host_port) do
    case String.split(host_port, ":", parts: 2) do
      [host] -> {:ok, host, ""}
      [host, port] -> with_port(host, ":" <> port)
    end
  end

  defp with_port(host, port) when port in ["", ":"], do: {:ok, host, ""}

  defp with_port(host, ":" <> port) do
    case Integer.parse(port) do
      {number, ""} when number in 1..0xFFFF//1 -> {:ok, host, ":#{number}"}
      _ -> {:error, :invalid}
    end
  end

  defp with_port(_host, _port), do: {:error, :invalid}

  # A mapped address stays IPv6 here, to keep the brackets that a URL needs.
  defp url_host("[" <> rest) do
    with {:ok, bits} <- network(:ipv6, String.trim_trailing(rest, "]")),
         do: {:ok, "[#{format(:ipv6, bits)}]"}
  end

  defp url_host(host) do
    case normalise(:ipv4, host) do
      {:ok, :ipv4, ip, _tags} -> {:ok, ip}
      {:error, :invalid} -> plain(:domain, host)
    end
  end

  # Whitespace and control characters would let a value add lines to a plain-text blocklist.
  defp printable?(value) do
    String.valid?(value) and not String.match?(value, ~r/[\s\p{C}\p{Z}]/u)
  end
end
