defmodule Busybody.Sources.Connector do
  @moduledoc """
  How to read one kind of feed. Adding a feed means adding a module and listing it here.
  """

  alias Busybody.Intel
  alias Busybody.Sources.Source

  alias Busybody.Sources.Connectors.{GenericList, MalwareBazaar, ThreatFox, URLhaus}

  @type feed_record :: term()
  @typedoc "Whatever a connector needs to continue from its last successful fetch."
  @type cursor :: map() | nil
  @type reason ::
          :missing_key
          | :unexpected_response
          | :not_https
          | :internal_address
          | :too_large
          | {:http_status, pos_integer()}
          | {:rate_limited, retry_after_seconds :: pos_integer() | nil}
          | {:unreachable, String.t()}
  @type field :: %{key: String.t(), label: String.t(), secret: boolean()}

  @callback fetch(Source.t(), cursor(), now :: DateTime.t()) ::
              {:ok, Enumerable.t(feed_record()), cursor()} | {:error, reason()}
  @doc "An empty list means the record has a shape the connector does not know."
  @callback to_reports(feed_record()) :: [Intel.entry()]
  @callback kind() :: String.t()
  @callback config_schema() :: [field()]
  @callback default_interval() :: minutes :: pos_integer()
  @doc "Terms that an admin must accept before the source can be enabled."
  @callback terms_url() :: String.t() | nil

  @connectors %{
    "generic_list" => GenericList,
    "malware_bazaar" => MalwareBazaar,
    "threatfox" => ThreatFox,
    "urlhaus" => URLhaus
  }

  @spec names() :: [String.t()]
  def names, do: Map.keys(@connectors)

  @spec module(String.t()) :: module()
  def module(name), do: Map.fetch!(@connectors, name)
end
