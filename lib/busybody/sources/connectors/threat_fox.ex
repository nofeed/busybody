defmodule Busybody.Sources.Connectors.ThreatFox do
  @moduledoc "Recent indicators from https://threatfox.abuse.ch/api/."

  @behaviour Busybody.Sources.Connector

  alias Busybody.Sources.Connector
  alias Busybody.Sources.Connectors.AbuseCh

  @max_days 7

  @types %{
    "domain" => :domain,
    "url" => :url,
    "md5_hash" => :md5,
    "sha1_hash" => :sha1,
    "sha256_hash" => :sha256
  }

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
  def to_reports(record) do
    with :ok <- AbuseCh.check(record, ["ioc", "threat_type"], ["malware_printable"]),
         {:ok, type, value, description} <- ioc(record),
         {:ok, first_seen} <- AbuseCh.time(record["first_seen"]),
         {:ok, last_seen} <- last_seen(record, first_seen),
         {:ok, confidence} <- confidence(record) do
      report = %{
        type: type,
        value: value,
        labels: Enum.uniq([record["malware_printable"], threat(record) | record["tags"] || []]),
        description: description,
        first_seen: first_seen,
        last_seen: last_seen,
        raw: record
      }

      {:ok, [Map.merge(report, confidence)]}
    end
  end

  defp ioc(%{"ioc_type" => "ip:port", "ioc" => ioc} = record) do
    case Defang.normalise_endpoint(ioc) do
      {:ok, type, ip, _tags, port} -> {:ok, type, ip, "#{description(record)}, port #{port}"}
      {:error, :invalid} -> AbuseCh.unknown()
    end
  end

  defp ioc(%{"ioc_type" => ioc_type, "ioc" => ioc} = record) when is_map_key(@types, ioc_type),
    do: {:ok, Map.fetch!(@types, ioc_type), ioc, description(record)}

  defp ioc(_record), do: AbuseCh.unknown()

  defp last_seen(%{"last_seen" => nil}, first_seen), do: {:ok, first_seen}
  defp last_seen(%{"last_seen" => last_seen}, _first_seen), do: AbuseCh.time(last_seen)
  defp last_seen(_record, _first_seen), do: AbuseCh.unknown()

  # Without a confidence, the source's own applies.
  defp confidence(%{"confidence_level" => level}) when level in 0..100,
    do: {:ok, %{confidence: level}}

  defp confidence(%{"confidence_level" => nil}), do: {:ok, %{}}
  defp confidence(record) when not is_map_key(record, "confidence_level"), do: {:ok, %{}}
  defp confidence(_record), do: AbuseCh.unknown()

  defp description(record), do: "#{record["malware_printable"]} #{threat(record)}"

  defp threat(%{"threat_type" => "botnet_cc"}), do: "botnet C2"
  defp threat(%{"threat_type" => threat}), do: String.replace(threat, "_", " ")
end
