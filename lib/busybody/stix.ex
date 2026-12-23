defmodule Busybody.Stix do
  @moduledoc """
  The STIX 2.1 form of observables, built with the stix library. Ecto tables stay the source of
  truth: this is the mapping, not the storage.
  """

  alias Busybody.Intel.{Normalise, TLP}
  alias Stix.V21.{MarkingDefinition, Observable}

  # The property of an observable that holds a value of each type, as patterns name it.
  @objects %{
    ipv4: {"ipv4-addr", ["value"]},
    ipv4_cidr: {"ipv4-addr", ["value"]},
    ipv6: {"ipv6-addr", ["value"]},
    ipv6_cidr: {"ipv6-addr", ["value"]},
    domain: {"domain-name", ["value"]},
    url: {"url", ["value"]},
    email: {"email-addr", ["value"]},
    md5: {"file", ["hashes", "MD5"]},
    sha1: {"file", ["hashes", "SHA-1"]},
    sha256: {"file", ["hashes", "SHA-256"]},
    sha512: {"file", ["hashes", "SHA-512"]}
  }

  # A network is told from an address by its value.
  @paths for {type, path} <- @objects,
             type not in [:ipv4_cidr, :ipv6_cidr],
             into: %{},
             do: {path, type}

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
  def observable(type, value) do
    {object_type, path} = Map.fetch!(@objects, type)
    Observable.new(object_type, path, value)
  end

  @doc """
  The values of `Stix.V21.Observable.values/1` that busybody stores, with their types. A defanged
  observable has none.

      iex> {:ok, file} = Stix.V21.File.new(hashes: %{"MD5" => "d41d8cd98f00b204e9800998ecf8427e"})
      iex> Busybody.Stix.values(file)
      [md5: "d41d8cd98f00b204e9800998ecf8427e"]
  """
  @spec values(struct()) :: [{Normalise.type(), String.t()}]
  def values(object) do
    for {object_type, path, value} <- Observable.values(object),
        type = @paths[{object_type, path}],
        do: {network(type, value), value}
  end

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
