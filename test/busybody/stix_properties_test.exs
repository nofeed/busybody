defmodule Busybody.StixPropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Busybody.Generators

  alias Busybody.Intel.Normalise
  alias Stix.V21.{DomainName, EmailAddr, File, IPv4Addr, IPv6Addr, URL}

  @moduletag :property

  property "an identifier is the one stix's own constructor gives, every time" do
    check all {type, raw} <- observable(),
              {:ok, type, value, _tags} = Normalise.normalise(type, raw),
              max_runs: runs(:pure) do
      expected =
        case sco(type, value) do
          {:ok, object} -> object.id
          {:error, %Stix.Error{}} -> nil
        end

      assert Busybody.Stix.id(type, value) == expected
      assert Busybody.Stix.id(type, value) == expected
    end
  end

  property "every spelling of a value has one identifier" do
    check all ip <- one_of([ipv4_tuple(:any), ipv6_tuple(:any)]),
              a <- ip_text(ip),
              b <- ip_text(ip),
              domain <- domain(),
              algo <- member_of([:md5, :sha1, :sha256, :sha512]),
              hash <- hex_hash(algo),
              max_runs: runs(:pure) do
      type = if tuple_size(ip) == 4, do: :ipv4, else: :ipv6
      assert id(type, a) == id(type, b)
      assert id(:domain, domain) == id(:domain, String.downcase(domain))
      assert id(algo, hash) == id(algo, String.downcase(hash))
    end
  end

  property "different values of one type have different identifiers" do
    check all type <- member_of(Normalise.types()),
              raws <- uniq_list_of(map(observable(type), &elem(&1, 1)), max_length: 20),
              max_runs: runs(:pure) do
      values =
        for raw <- raws, {:ok, ^type, value, _tags} <- [Normalise.normalise(type, raw)], do: value

      ids = for value <- Enum.uniq(values), id = Busybody.Stix.id(type, value), id != nil, do: id

      assert ids == Enum.uniq(ids)
    end
  end

  property "a value that stix refuses has no identifier, and nothing raises" do
    check all raw <- url(url_host(), ~c"|^`{}\\\"<>"),
              {:ok, :url, value, _tags} = Normalise.normalise(:url, raw),
              max_runs: runs(:pure) do
      case URL.new(value: value) do
        {:ok, url} -> assert Busybody.Stix.id(:url, value) == url.id
        {:error, %Stix.Error{}} -> assert Busybody.Stix.id(:url, value) == nil
      end
    end
  end

  defp id(type, raw) do
    {:ok, type, value, _tags} = Normalise.normalise(type, raw)
    Busybody.Stix.id(type, value)
  end

  # Written out here, apart from `Busybody.Stix`, so that the test checks it.
  defp sco(type, value) when type in [:ipv4, :ipv4_cidr], do: IPv4Addr.new(value: value)
  defp sco(type, value) when type in [:ipv6, :ipv6_cidr], do: IPv6Addr.new(value: value)
  defp sco(:domain, value), do: DomainName.new(value: value)
  defp sco(:url, value), do: URL.new(value: value)
  defp sco(:email, value), do: EmailAddr.new(value: value)
  defp sco(:md5, value), do: File.new(hashes: %{"MD5" => value})
  defp sco(:sha1, value), do: File.new(hashes: %{"SHA-1" => value})
  defp sco(:sha256, value), do: File.new(hashes: %{"SHA-256" => value})
  defp sco(:sha512, value), do: File.new(hashes: %{"SHA-512" => value})
end
