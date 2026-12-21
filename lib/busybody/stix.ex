defmodule Busybody.Stix do
  @moduledoc """
  The STIX 2.1 form of observables, built with the stix library. Ecto tables stay the source of
  truth: this is the mapping, not the storage.
  """

  alias Busybody.Intel.Normalise
  alias Stix.V21.{DomainName, EmailAddr, File, IPv4Addr, IPv6Addr, URL}

  @hashes %{md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512"}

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
