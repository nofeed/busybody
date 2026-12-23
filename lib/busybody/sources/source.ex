defmodule Busybody.Sources.Source do
  @moduledoc "A feed, how often to fetch it, and the defaults for what it reports."

  use Ecto.Schema

  import Ecto.Changeset

  alias Busybody.EncryptedMap
  alias Busybody.Intel.{Normalise, TLP}
  alias Busybody.Sources.Connector

  @type t :: %__MODULE__{}

  schema "sources" do
    field :name, :string
    field :connector, :string
    field :config, :map, default: %{}
    field :interval_minutes, :integer
    field :enabled, :boolean, default: false
    field :confidence, :integer
    # Sources of one provider copy from each other, so they count as one when they agree.
    field :provider, :string
    field :min_ipv4_prefix, :integer, default: 16
    # Values with other tags of `Busybody.Intel.Normalise` are rejected.
    field :accepted_tags, {:array, Ecto.Enum},
      values: Normalise.tags(),
      default: []

    field :tlp, Ecto.Enum, values: TLP.levels(), default: :clear
    field :ttl_days, :integer
    field :secrets, EncryptedMap, redact: true
    field :cursor, :map
    field :feed_version, :integer, default: 0
    field :terms_accepted_at, :utc_datetime_usec
    field :next_fetch_at, :utc_datetime_usec
    field :failures, :integer, default: 0

    timestamps(type: :utc_datetime_usec)
  end

  @doc """
  Changes the settings of a source. The API root is found by a connection test, never set here:
  one in `config` is ignored, and the stored one stays while the URL does. A new URL or collection
  is a new feed: the cursor goes, and `feed_version` goes up, so a fetch of the old feed stops.
  Saving it raises `Ecto.StaleEntryError` if the feed changed since the
  source was read. A setting with an `:integer` range in the connector's `config_schema/0` is
  a whole number in it, or absent.
  """
  @spec config_changeset(t(), %{optional(String.t()) => term()}) :: Ecto.Changeset.t()
  def config_changeset(%__MODULE__{} = source, config) do
    same_url? = config["url"] == source.config["url"]
    root = if same_url?, do: Map.take(source.config, ["api_root"]), else: %{}
    config = config |> Map.delete("api_root") |> Map.merge(root)

    changeset =
      if same_url? and config["collection_id"] == source.config["collection_id"],
        do: change(source, config: config),
        else: new_feed(source, config)

    Enum.reduce(Connector.module(source.connector).config_schema(), changeset, &check_integer/2)
  end

  defp new_feed(source, config),
    do: source |> change(config: config, cursor: nil) |> optimistic_lock(:feed_version)

  defp check_integer(%{key: key, label: label, integer: first..last//_}, changeset) do
    config = get_field(changeset, :config)

    case whole(config[key]) do
      nil ->
        put_change(changeset, :config, Map.delete(config, key))

      number when number in first..last//1 ->
        put_change(changeset, :config, %{config | key => number})

      _other ->
        add_error(changeset, :config, "#{label}: a whole number from #{first} to #{last}")
    end
  end

  defp check_integer(_field, changeset), do: changeset

  defp whole(value) when value in [nil, ""], do: nil
  defp whole(value) when is_integer(value), do: value

  defp whole(value) when is_binary(value) do
    case Integer.parse(value) do
      {number, ""} -> number
      _other -> :invalid
    end
  end

  defp whole(_value), do: :invalid
end
