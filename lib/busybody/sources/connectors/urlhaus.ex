defmodule Busybody.Sources.Connectors.URLhaus do
  @moduledoc """
  Recent malware URLs from https://urlhaus.abuse.ch/api/.

  Only the URL is reported, never its host: much malware sits on shared hosts such as GitHub.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Sources.Connector
  alias Busybody.Sources.Connectors.AbuseCh

  @impl true
  def kind, do: "abuse.ch API"

  @impl true
  def default_interval, do: 15

  @impl true
  defdelegate config_schema, to: AbuseCh

  @impl true
  defdelegate terms_url, to: AbuseCh

  @impl true
  def fetch(source, _cursor, _now) do
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"

    with {:ok, records} <- AbuseCh.request(source, "urls", url: url),
         do: {:ok, Connector.items(records, nil)}
  end

  @impl true
  def to_reports(record) do
    with :ok <- AbuseCh.check(record, ["url", "threat"], ["url_status"]),
         {:ok, added} <- AbuseCh.time(record["date_added"]) do
      threat = String.replace(record["threat"], "_", " ")

      report = %{
        type: :url,
        value: record["url"],
        labels: Enum.uniq([threat | record["tags"] || []]),
        description: "#{String.capitalize(threat)}, #{record["url_status"]}",
        first_seen: added,
        raw: record
      }

      # A URL that still serves malware counts as seen now.
      case record do
        %{"url_status" => "online"} -> {:ok, [report]}
        _ -> {:ok, [Map.put(report, :last_seen, added)]}
      end
    end
  end
end
