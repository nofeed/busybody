defmodule Busybody.Intel.Indicator do
  @moduledoc """
  The types of indicator, and the one normal form of each value.

  An observable is identified by `(type, value)`, so everything that stores or looks up a value
  passes through `normalise/2` first.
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
    :sha256
  ]

  # Address space that never identifies a host on the internet, as the leading bits of the address.
  @reserved_ipv4 [
    <<0>>,
    <<10>>,
    <<100, 1::2>>,
    <<127>>,
    <<169, 254>>,
    <<172, 1::4>>,
    <<192, 0, 0>>,
    <<192, 0, 2>>,
    <<192, 168>>,
    <<198, 9::7>>,
    <<198, 51, 100>>,
    <<203, 0, 113>>,
    # Multicast, reserved and broadcast.
    <<7::3>>
  ]

  # Only 2000::/3 is global unicast. The last two are documentation ranges inside it.
  @reserved_ipv6 [<<0::3>>, <<1::2>>, <<1::1>>, <<0x2001::16, 0x0DB8::16>>, <<0x3FFF::16, 0::4>>]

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
  @type reason :: :invalid | :not_public

  @spec types() :: [type()]
  def types, do: @types

  @doc """
  Returns the normal form of a value of the given type.

      iex> Busybody.Intel.Indicator.normalise(:domain, "Evil.Example.COM.")
      {:ok, "evil.example.com"}

      iex> Busybody.Intel.Indicator.normalise(:ipv4_cidr, "1.10.16.7/20")
      {:ok, "1.10.16.0/20"}

      iex> Busybody.Intel.Indicator.normalise(:md5, "abc")
      {:error, :invalid}
  """
  @spec normalise(type(), String.t()) :: {:ok, String.t()} | {:error, :invalid}
  def normalise(:md5, <<hex::binary-size(32)>>), do: hex(hex)
  def normalise(:sha1, <<hex::binary-size(40)>>), do: hex(hex)
  def normalise(:sha256, <<hex::binary-size(64)>>), do: hex(hex)

  def normalise(type, value) when type in [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr] do
    with {:ok, bits} <- network(type, value), do: {:ok, format(type, bits)}
  end

  def normalise(:domain, value) when byte_size(value) <= 254 do
    domain = value |> String.downcase(:ascii) |> String.trim_trailing(".")
    labels = String.split(domain, ".")

    if length(labels) > 1 and byte_size(domain) <= 253 and Enum.all?(labels, &label?/1) and
         not numeric?(List.last(labels)),
       do: {:ok, domain},
       else: {:error, :invalid}
  end

  def normalise(:email, value) do
    with [local, domain] when byte_size(local) in 1..64 <- String.split(value, "@"),
         true <- printable?(local),
         {:ok, domain} <- normalise(:domain, domain) do
      {:ok, String.downcase(local, :ascii) <> "@" <> domain}
    else
      _ -> {:error, :invalid}
    end
  end

  # Longer values do not fit in an index of PostgreSQL.
  def normalise(:url, value) when byte_size(value) > @max_url, do: {:error, :invalid}

  # Not `URI.new/1`: malicious URLs often break the RFC, and must be kept as they were seen.
  def normalise(:url, value) do
    with {:ok, scheme, userinfo, host, port, rest} <- split_url(value),
         {:ok, host} <- url_host(host) do
      {:ok, scheme <> "://" <> userinfo <> host <> port <> rest}
    end
  end

  def normalise(type, value) when type in @types and is_binary(value), do: {:error, :invalid}

  @doc """
  Finds the type of a value and normalises it.

      iex> Busybody.Intel.Indicator.classify("HTTP://Example.com/A")
      {:ok, :url, "http://example.com/A"}
  """
  @spec classify(String.t()) :: {:ok, type(), String.t()} | {:error, :invalid}
  def classify(value) do
    Enum.find_value(@types, {:error, :invalid}, fn type ->
      case normalise(type, value) do
        {:ok, normal} -> {:ok, type, normal}
        {:error, :invalid} -> nil
      end
    end)
  end

  @doc """
  Checks that a normalised value does not point at private, loopback, documentation or other
  reserved addresses. Blocking those would break the network that uses the blocklist.
  """
  @spec check_public(type(), String.t()) :: :ok | {:error, :not_public}
  def check_public(type, value) when type in [:ipv4, :ipv4_cidr],
    do: check_reserved(type, value, @reserved_ipv4)

  def check_public(type, value) when type in [:ipv6, :ipv6_cidr],
    do: check_reserved(type, value, @reserved_ipv6)

  def check_public(:url, value) do
    with {:ok, _scheme, _userinfo, host, _port, _rest} <- split_url(value),
         {:ok, type, ip} <- host |> String.replace(["[", "]"], "") |> classify(),
         true <- type in [:ipv4, :ipv6] do
      check_public(type, ip)
    else
      _ -> :ok
    end
  end

  def check_public(type, _value) when type in @types, do: :ok

  @doc "Checks that a normalised network is not so large that one mistake blocks much of the internet."
  @spec check_size(type(), String.t(), min_ipv4_prefix :: 0..32) :: :ok | {:error, :too_large}
  def check_size(:ipv4_cidr, value, min_prefix), do: check_prefix(:ipv4_cidr, value, min_prefix)
  def check_size(:ipv6_cidr, value, _min), do: check_prefix(:ipv6_cidr, value, @min_ipv6_prefix)
  def check_size(type, _value, _min) when type in @types, do: :ok

  defp check_prefix(type, value, min_prefix) do
    {:ok, bits} = network(type, value)
    if bit_size(bits) < min_prefix, do: {:error, :too_large}, else: :ok
  end

  defp check_reserved(type, value, reserved) do
    {:ok, bits} = network(type, value)
    if Enum.any?(reserved, &overlap?(&1, bits)), do: {:error, :not_public}, else: :ok
  end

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
    case :inet.parse_strict_address(String.to_charlist(value)) do
      {:ok, {a, b, c, d}} when size == 32 ->
        {:ok, <<a, b, c, d>>}

      {:ok, {a, b, c, d, e, f, g, h}} when size == 128 ->
        {:ok, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>}

      _ ->
        {:error, :invalid}
    end
  end

  defp format(:ipv4, <<a, b, c, d>>), do: ntoa({a, b, c, d})

  defp format(:ipv6, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>),
    do: ntoa({a, b, c, d, e, f, g, h})

  defp format(:ipv4_cidr, bits), do: format(:ipv4, pad(bits, 32)) <> "/#{bit_size(bits)}"
  defp format(:ipv6_cidr, bits), do: format(:ipv6, pad(bits, 128)) <> "/#{bit_size(bits)}"

  defp pad(bits, size), do: <<bits::bitstring, 0::size(size - bit_size(bits))>>

  defp ntoa(address), do: address |> :inet.ntoa() |> List.to_string()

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

  defp url_host("[" <> rest) do
    with {:ok, ip} <- normalise(:ipv6, String.trim_trailing(rest, "]")), do: {:ok, "[#{ip}]"}
  end

  defp url_host(host) do
    with {:error, :invalid} <- normalise(:ipv4, host), do: normalise(:domain, host)
  end

  # Whitespace and control characters would let a value add lines to a plain-text blocklist.
  defp printable?(value) do
    String.valid?(value) and not String.match?(value, ~r/[\s\p{C}\p{Z}]/u)
  end
end
