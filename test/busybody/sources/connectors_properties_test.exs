defmodule Busybody.Sources.ConnectorsPropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Busybody.Generators

  alias Busybody.Intel.Normalise
  alias Busybody.Sources.Connectors.ThreatFox

  @moduletag :property

  @threatfox %{
    "ioc" => "93.184.216.34:443",
    "ioc_type" => "ip:port",
    "threat_type" => "botnet_cc",
    "malware_printable" => "Cobalt Strike",
    "confidence_level" => 75,
    "first_seen" => "2026-12-20 03:54:11 UTC",
    "last_seen" => nil,
    "tags" => ["c2"]
  }
  @urlhaus %{
    "url" => "http://evil.example/a",
    "url_status" => "online",
    "threat" => "malware_download",
    "date_added" => "2026-12-20 03:54:11 UTC",
    "tags" => ["elf"]
  }
  @malware_bazaar %{
    "sha256_hash" => String.duplicate("a", 64),
    "sha1_hash" => String.duplicate("b", 40),
    "md5_hash" => String.duplicate("c", 32),
    "first_seen" => "2026-12-20 03:54:11",
    "signature" => "Mirai",
    "file_type" => "elf",
    "tags" => ["mirai"]
  }

  property "a ThreatFox ip:port is the address as Normalise gives it, with the port in the description" do
    check all {type, text} <- one_of([observable(:ipv4), observable(:ipv6)]),
              port <- integer(1..65_535),
              zeros <- integer(0..3),
              max_runs: runs(:pure) do
      host = if type == :ipv6, do: "[#{text}]", else: text
      ioc = "#{host}:#{String.duplicate("0", zeros)}#{port}"

      assert {:ok, [report]} = ThreatFox.to_reports(%{@threatfox | "ioc" => ioc})
      assert {:ok, normal_type, normal, _tags} = Normalise.normalise(type, text)
      assert {report.type, report.value} == {normal_type, normal}
      assert String.ends_with?(report.description, ", port #{port}")
    end
  end

  property "a ThreatFox ip:port without a usable port, or IPv6 without brackets, is rejected" do
    check all {type, text} <- one_of([observable(:ipv4), observable(:ipv6)]),
              port <-
                one_of([constant("0"), constant(""), map(integer(65_536..999_999), &to_string/1)]),
              max_runs: runs(:pure) do
      host = if type == :ipv6, do: "[#{text}]", else: text
      assert {:error, _reason} = ThreatFox.to_reports(%{@threatfox | "ioc" => "#{host}:#{port}"})

      if type == :ipv6,
        do:
          assert({:error, _reason} = ThreatFox.to_reports(%{@threatfox | "ioc" => "#{text}:443"}))
    end
  end

  # A record of a shape the connector does not know is counted, and never stops the run.
  for {connector, record} <- [
        ThreatFox: @threatfox,
        URLhaus: @urlhaus,
        MalwareBazaar: @malware_bazaar
      ] do
    @connector Module.concat(Busybody.Sources.Connectors, connector)
    @record record

    property "#{connector} gives reports or an error for any record, and never raises" do
      check all record <- odd(@record), max_runs: runs(:pure) do
        assert match?({:ok, [_ | _]}, @connector.to_reports(record)) or
                 match?({:error, reason} when is_binary(reason), @connector.to_reports(record))
      end
    end
  end

  # The record with some fields gone or holding another JSON value.
  defp odd(record) do
    json =
      one_of([
        constant(nil),
        boolean(),
        integer(),
        float(),
        string(:printable, max_length: 30),
        constant("2026-13-45 99:99:99"),
        list_of(one_of([constant(nil), integer(), string(:printable, max_length: 5)]),
          max_length: 3
        ),
        constant(%{"a" => 1})
      ])

    gen all changes <-
              list_of(tuple({member_of(Map.keys(record)), one_of([constant(:drop), json])}),
                max_length: 3
              ) do
      Enum.reduce(changes, record, fn
        {key, :drop}, record -> Map.delete(record, key)
        {key, value}, record -> Map.put(record, key, value)
      end)
    end
  end
end
