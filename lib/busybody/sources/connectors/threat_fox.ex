defmodule Busybody.Sources.Connectors.ThreatFox do
  @moduledoc "Recent indicators from https://threatfox.abuse.ch/api/."

  @behaviour Busybody.Sources.Connector

  alias Busybody.Sources.Connector
  alias Busybody.Sources.Connectors.AbuseCh

  @max_days 7

  @impl true
  def kind, do: "abuse.ch API"

  @impl true
  def default_interval, do: 15

  @impl true
  defdelegate config_schema, to: AbuseCh

  @impl true
  defdelegate terms_url, to: AbuseCh

  # The API only counts in whole days, so ask for enough to cover the time since the last fetch.
  @impl true
  def fetch(source, cursor, now) do
    body = JSON.encode!(%{query: "get_iocs", days: days(cursor, now)})
    options = [method: :post, url: "https://threatfox-api.abuse.ch/api/v1/", body: body]

    with {:ok, records} <- AbuseCh.request(source, "data", options),
         do: {:ok, Connector.items(records, %{"fetched_at" => DateTime.to_iso8601(now)})}
  end

  defp days(nil, _now), do: @max_days

  defp days(%{"fetched_at" => fetched_at}, now) do
    {:ok, fetched_at, 0} = DateTime.from_iso8601(fetched_at)
    min(DateTime.diff(now, fetched_at, :day) + 1, @max_days)
  end

  @impl true
  def to_reports(%{"ioc_type" => "ip:port", "ioc" => ioc} = record) do
    case Regex.run(~r/^\[?(.+?)\]?:(\d+)$/, ioc) do
      [_, ip, port] ->
        type = if String.contains?(ip, ":"), do: :ipv6, else: :ipv4
        {:ok, [report(type, ip, description(record) <> ", port " <> port, record)]}

      nil ->
        AbuseCh.unknown()
    end
  end

  def to_reports(%{"ioc_type" => "domain"} = record), do: report(:domain, record)
  def to_reports(%{"ioc_type" => "url"} = record), do: report(:url, record)
  def to_reports(%{"ioc_type" => "md5_hash"} = record), do: report(:md5, record)
  def to_reports(%{"ioc_type" => "sha1_hash"} = record), do: report(:sha1, record)
  def to_reports(%{"ioc_type" => "sha256_hash"} = record), do: report(:sha256, record)
  def to_reports(_record), do: AbuseCh.unknown()

  defp report(type, record), do: {:ok, [report(type, record["ioc"], description(record), record)]}

  defp report(type, value, description, record) do
    first_seen = AbuseCh.time(record["first_seen"])

    %{
      type: type,
      value: value,
      confidence: record["confidence_level"],
      labels: Enum.uniq([record["malware_printable"], threat(record) | record["tags"] || []]),
      description: description,
      first_seen: first_seen,
      last_seen: last_seen(record, first_seen),
      raw: record
    }
  end

  defp last_seen(%{"last_seen" => nil}, first_seen), do: first_seen
  defp last_seen(%{"last_seen" => last_seen}, _first_seen), do: AbuseCh.time(last_seen)

  defp description(record), do: "#{record["malware_printable"]} #{threat(record)}"

  defp threat(%{"threat_type" => "botnet_cc"}), do: "botnet C2"
  defp threat(%{"threat_type" => threat}), do: String.replace(threat, "_", " ")
end
