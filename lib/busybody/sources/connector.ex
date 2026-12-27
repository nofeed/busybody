defmodule Busybody.Sources.Connector do
  @moduledoc """
  How to read one kind of feed. Adding a feed means adding a module and listing it here.
  """

  alias Busybody.Intel
  alias Busybody.Sources.Source

  alias Busybody.Sources.Connectors.{GenericList, MalwareBazaar, Taxii, ThreatFox, URLhaus}

  @type feed_record :: term()
  @typedoc "Whatever a connector needs to continue from its last successful fetch."
  @type cursor :: map() | nil
  @type reason ::
          :missing_key
          | :unexpected_response
          | :not_https
          | :internal_address
          | :http_with_secret
          | :too_large
          | :compressed_reply
          | :compressed_file
          | :no_record_read
          | {:http_status, pos_integer()}
          | {:rate_limited, retry_after_seconds :: pos_integer() | nil}
          | {:unreachable, String.t()}
          | {:taxii, String.t()}
          | {:crashed, exception :: String.t()}
  @typedoc """
  A setting of a connector. One with `:integer` holds a whole number in that range, one with
  `:options` one of those values, and one with `:boolean` is `true` or absent.
  """
  @type field :: %{
          required(:key) => String.t(),
          required(:label) => String.t(),
          required(:secret) => boolean(),
          optional(:integer) => Range.t(),
          optional(:options) => [String.t()],
          optional(:boolean) => true
        }

  @typedoc "Where the terms of a feed are, and what an admin must know before accepting them."
  @type terms :: %{url: String.t(), notice: String.t(), notice_url: String.t()}

  @typedoc """
  What a fetch streams. `{:cursor, cursor}` is saved with the records before it, in the
  transaction that stores the last of them. `{:rejected, reason, stix_type}` stands for a record
  that could not be read, with its STIX type if it has one.
  """
  @type item ::
          {:record, feed_record()}
          | {:cursor, cursor()}
          | {:rejected, String.t(), String.t() | nil}

  @doc "Reading the stream may raise; the records stored before that stay, with their cursor."
  @callback fetch(Source.t(), cursor(), now :: DateTime.t()) ::
              {:ok, Enumerable.t(item())} | {:error, reason()}
  @doc """
  The reports in a record, with the STIX object they come from, if any, to be kept once. `:skip` keeps a STIX object that busybody cannot map yet, with the
  reason. `:error` rejects a record of a shape the connector does not know.
  """
  @callback to_reports(feed_record()) ::
              {:ok, [Intel.entry()]}
              | {:ok, [Intel.entry()], object :: map()}
              | {:skip, String.t(), map()}
              | {:error, String.t()}
  @callback kind() :: String.t()
  @callback config_schema() :: [field()]
  @callback default_interval() :: minutes :: pos_integer()
  @doc "Terms that an admin must accept before the source can be enabled."
  @callback terms() :: terms() | nil

  @connectors %{
    "generic_list" => GenericList,
    "malware_bazaar" => MalwareBazaar,
    "taxii" => Taxii,
    "threatfox" => ThreatFox,
    "urlhaus" => URLhaus
  }

  @doc "Streams `records` as items, with `cursor` after them if there is one."
  @spec items(Enumerable.t(feed_record()), cursor()) :: Enumerable.t(item())
  def items(records, nil), do: Stream.map(records, &{:record, &1})
  def items(records, cursor), do: Stream.concat(items(records, nil), [{:cursor, cursor}])

  @doc "Whether a feed of this kind can be a whole list, where a missing value has been removed."
  @spec whole_list?(String.t()) :: boolean()
  def whole_list?(name), do: name == "generic_list"

  @spec names() :: [String.t()]
  def names, do: Map.keys(@connectors)

  @spec module(String.t()) :: module()
  def module(name), do: Map.fetch!(@connectors, name)
end
