defmodule Busybody.Stix do
  @moduledoc """
  The STIX 2.1 form of observables, built with the stix library. Ecto tables stay the source of
  truth: this is the mapping, not the storage.
  """

  alias Busybody.Intel.{Normalise, TLP}
  alias Stix.V21.{DomainName, EmailAddr, File, IPv4Addr, IPv6Addr, MarkingDefinition, URL}

  @hashes %{md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512"}

  # The properties of observables that hold a value busybody stores, as patterns name them.
  @paths Map.merge(
           %{
             {"ipv4-addr", ["value"]} => :ipv4,
             {"ipv6-addr", ["value"]} => :ipv6,
             {"domain-name", ["value"]} => :domain,
             {"url", ["value"]} => :url,
             {"email-addr", ["value"]} => :email
           },
           Map.new(@hashes, fn {type, name} -> {{"file", ["hashes", name]}, type} end)
         )

  @tlp %{
    "clear" => :clear,
    "green" => :green,
    "amber" => :amber,
    "amber+strict" => :amber_strict,
    "red" => :red
  }

  @doc """
  The cyber-observable of a normalised value. A hash becomes a file with that one hash.

      iex> {:ok, address} = Busybody.Stix.observable(:ipv4, "198.51.100.3")
      iex> address.id
      "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"
  """
  @spec observable(Normalise.type(), String.t()) :: {:ok, struct()} | {:error, Stix.Error.t()}
  def observable(type, value) when type in [:ipv4, :ipv4_cidr], do: IPv4Addr.new(value: value)
  def observable(type, value) when type in [:ipv6, :ipv6_cidr], do: IPv6Addr.new(value: value)
  def observable(:domain, value), do: DomainName.new(value: value)
  def observable(:url, value), do: URL.new(value: value)
  def observable(:email, value), do: EmailAddr.new(value: value)

  def observable(type, value) when is_map_key(@hashes, type),
    do: File.new(hashes: %{Map.fetch!(@hashes, type) => value})

  @doc """
  The values of a cyber-observable that busybody stores, with their types.

      iex> {:ok, file} = Stix.V21.File.new(hashes: %{"MD5" => "d41d8cd98f00b204e9800998ecf8427e"})
      iex> Busybody.Stix.values(file)
      [md5: "d41d8cd98f00b204e9800998ecf8427e"]
  """
  @spec values(struct()) :: [{Normalise.type(), String.t()}]
  def values(%IPv4Addr{value: value}), do: [{network(:ipv4, value), value}]
  def values(%IPv6Addr{value: value}), do: [{network(:ipv6, value), value}]
  def values(%DomainName{value: value}), do: [domain: value]
  def values(%URL{value: value}), do: [url: value]
  def values(%EmailAddr{value: value}), do: [email: value]

  def values(%File{hashes: %{} = hashes}),
    do: for({type, name} <- @hashes, value = hashes[name], do: {type, value})

  def values(_object), do: []

  @doc """
  The values of `Stix.Pattern.values/1` that busybody stores, with their types, and whether each
  is partial: ANDed with another condition, so it may be harmless alone.

      iex> {:ok, pattern} = Stix.Pattern.parse("[domain-name:value = 'evil.example'] AND [file:name = 'a']")
      iex> Busybody.Stix.pattern_values(pattern)
      [{:domain, "evil.example", true}]

      iex> {:ok, pattern} = Stix.Pattern.parse("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' AND file:name = 'a']")
      iex> Busybody.Stix.pattern_values(pattern)
      [{:md5, "d41d8cd98f00b204e9800998ecf8427e", false}]
  """
  @spec pattern_values(Stix.Pattern.t()) :: [{Normalise.type(), String.t(), boolean()}]
  def pattern_values(pattern) do
    for {object_type, path, value, partial} <- Stix.Pattern.values(pattern),
        type = @paths[{object_type, path}],
        do: {network(type, value), value, partial}
  end

  defp network(type, value) do
    case {type, String.contains?(value, "/")} do
      {:ipv4, true} -> :ipv4_cidr
      {:ipv6, true} -> :ipv6_cidr
      {type, _network?} -> type
    end
  end

  @doc """
  The strictest TLP of the published TLP markings among `refs`, from
  `Stix.V21.MarkingDefinition.strictest_tlp/1`, or nil if there is none.

      iex> Busybody.Stix.tlp([Stix.V21.MarkingDefinition.tlp("1.0", "amber").id])
      :amber
  """
  @spec tlp([String.t()] | nil) :: TLP.t() | nil
  def tlp(refs), do: @tlp[MarkingDefinition.strictest_tlp(refs || [])]

  @doc """
  The deterministic identifier of the observable, or nil when stix refuses the value. Busybody keeps
  values as they were seen, so stix refuses some URLs, such as those with `|`.
  """
  @spec id(Normalise.type(), String.t()) :: String.t() | nil
  def id(type, value) do
    case observable(type, value) do
      {:ok, object} -> object.id
      {:error, %Stix.Error{}} -> nil
    end
  end
end
