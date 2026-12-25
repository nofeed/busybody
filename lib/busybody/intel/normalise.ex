defmodule Busybody.Intel.Normalise do
  @moduledoc """
  The types of indicator that busybody stores, the one normal form of each value, and the tags of
  values that are not on the public internet.

  An observable is identified by `(type, value)`, so everything that stores or looks up a value
  passes through `normalise/2` first. The forms and tags are those of `Defang.normalise/2`.
  busybody keeps the tags of special ranges, including `overlaps_` ones for a network that holds
  part of a range, and `:host_bits`, since a network written with host bits may be one host with
  its netmask. `:unknown_tld` and `:ambiguous` describe the text, not where it points, and
  blocklists serve only values without tags. Each caller decides what to do with the tags it
  keeps; `:host_bits` is never stored.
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

  @internal [:private, :loopback, :link_local, :documentation, :multicast, :reserved]

  @tags @internal ++
          [
            :overlaps_private,
            :overlaps_loopback,
            :overlaps_link_local,
            :overlaps_documentation,
            :overlaps_multicast,
            :overlaps_reserved
          ]

  @min_ipv4_prefix 16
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
  @type tag ::
          :private
          | :loopback
          | :link_local
          | :documentation
          | :multicast
          | :reserved
          | :overlaps_private
          | :overlaps_loopback
          | :overlaps_link_local
          | :overlaps_documentation
          | :overlaps_multicast
          | :overlaps_reserved
          | :host_bits
  @type result :: {:ok, type(), String.t(), [tag()]} | {:error, :invalid}

  @spec types() :: [type()]
  def types, do: @types

  @doc "The tags an observable can be stored with: all but `:host_bits`."
  @spec tags() :: [tag()]
  def tags, do: @tags

  @doc "Whether the tags are those of a value that is wholly outside the public internet."
  @spec internal?([Defang.Match.tag()]) :: boolean()
  def internal?(tags), do: Enum.any?(tags, &(&1 in @internal))

  @doc """
  Returns the type, the normal form and the special-range tags of a value given as the type. The
  type changes only for an IPv4-mapped IPv6 address or network, which is IPv4.

      iex> Busybody.Intel.Normalise.normalise(:domain, "Evil.Example.COM.")
      {:ok, :domain, "evil.example.com", []}

      iex> Busybody.Intel.Normalise.normalise(:ipv4_cidr, "10.1.16.7/20")
      {:ok, :ipv4_cidr, "10.1.16.0/20", [:private, :host_bits]}

      iex> Busybody.Intel.Normalise.normalise(:ipv6, "::FFFF:127.0.0.1")
      {:ok, :ipv4, "127.0.0.1", [:loopback]}

      iex> Busybody.Intel.Normalise.normalise(:domain, "evil.zz")
      {:ok, :domain, "evil.zz", []}

      iex> Busybody.Intel.Normalise.normalise(:md5, "abc")
      {:error, :invalid}
  """
  @spec normalise(type(), String.t()) :: result()
  def normalise(type, value) when type in @types, do: special(Defang.normalise(type, value))

  @doc """
  Finds the type of a value and normalises it. A value that defang finds to be of a type busybody
  does not store, such as the file name `report.pdf`, is invalid.

      iex> Busybody.Intel.Normalise.classify("HTTP://Example.com/A")
      {:ok, :url, "http://example.com/A", []}

      iex> Busybody.Intel.Normalise.classify("report.pdf")
      {:error, :invalid}
  """
  @spec classify(String.t()) :: result()
  def classify(value) do
    case Defang.normalise(value) do
      {:ok, type, _value, _tags} = result when type in @types -> special(result)
      _other -> {:error, :invalid}
    end
  end

  defp special({:ok, type, value, tags}),
    do: {:ok, type, value, Enum.filter(tags, &(&1 in [:host_bits | @tags]))}

  defp special({:error, :invalid}), do: {:error, :invalid}

  @doc "The shortest prefixes of the networks that a person may add to a blocklist."
  @spec min_prefixes() :: %{ipv4: 0..32, ipv6: 0..128}
  def min_prefixes, do: %{ipv4: @min_ipv4_prefix, ipv6: @min_ipv6_prefix}

  @doc "Checks that a normalised network is not so large that one mistake blocks much of the internet."
  @spec check_size(type(), String.t(), min_ipv4_prefix :: 0..32) :: :ok | {:error, :too_large}
  def check_size(:ipv4_cidr, value, min_prefix), do: check_prefix(value, min_prefix)
  def check_size(:ipv6_cidr, value, _min), do: check_prefix(value, @min_ipv6_prefix)
  def check_size(type, _value, _min) when type in @types, do: :ok

  defp check_prefix(value, min_prefix) do
    [_address, prefix] = String.split(value, "/")
    if String.to_integer(prefix) < min_prefix, do: {:error, :too_large}, else: :ok
  end
end
