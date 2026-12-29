defmodule Busybody.Sources.Source do
  @moduledoc "A feed, how often to fetch it, and the defaults for what it reports."

  use Ecto.Schema

  import Ecto.Changeset

  alias Busybody.EncryptedMap
  alias Busybody.Intel.{Normalise, TLP}
  alias Busybody.Sources.Connector
  alias Busybody.Storable

  @type t :: %__MODULE__{}

  # 30 days.
  @max_interval 43_200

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

    # A value that disappears from the list has been removed. Some lists hold only the latest ones.
    field :whole_list, :boolean, default: false
    field :secrets, EncryptedMap, redact: true
    field :cursor, :map
    field :feed_version, :integer, default: 0
    field :terms_accepted_at, :utc_datetime_usec
    # Nothing it reported counts from then on, until it is restored.
    field :withdrawn_at, :utc_datetime_usec
    field :next_fetch_at, :utc_datetime_usec
    field :failures, :integer, default: 0

    timestamps(type: :utc_datetime_usec)
  end

  @doc """
  Changes a source from the Sources page. `params` holds its name, interval and confidence,
  whether a list is whole, and the connector's settings and secrets under their keys in `config_schema/0`.

  Secrets are write-only: an empty one keeps the stored value. A URL on another host or port drops
  the stored secrets, so a key is never sent to a server it was not entered for.

  A plain http URL needs the connector's `allow_http` setting, which no source with a secret may
  have.
  """
  @spec changeset(t(), %{optional(String.t()) => term()}) :: Ecto.Changeset.t()
  def changeset(%__MODULE__{} = source, params) do
    {secrets, settings} =
      Enum.split_with(Connector.module(source.connector).config_schema(), & &1.secret)

    source
    |> config_changeset(filled(settings, params))
    |> cast(params, [:name, :interval_minutes, :confidence | whole_list(source)])
    |> validate_required([:name, :interval_minutes, :confidence])
    |> validate_length(:name, max: 100)
    |> validate_number(:interval_minutes, greater_than: 0, less_than_or_equal_to: @max_interval)
    |> validate_number(:confidence, greater_than_or_equal_to: 0, less_than_or_equal_to: 100)
    |> unique_constraint(:name)
    |> Storable.validate([:name, :config])
    |> check_url(settings)
    |> put_secrets(source, filled(secrets, params))
    |> refuse_http_with_secret()
  end

  defp whole_list(source),
    do: if(Connector.whole_list?(source.connector), do: [:whole_list], else: [])

  defp filled(fields, params),
    do:
      for(%{key: key} <- fields, params[key] not in [nil, ""], into: %{}, do: {key, params[key]})

  defp check_url(changeset, settings) do
    config = get_field(changeset, :config)
    field = Enum.find(settings, &(&1.key == "url"))
    scheme = config["url"] && URI.parse(config["url"]).scheme

    cond do
      !field ->
        changeset

      !config["url"] ->
        add_error(changeset, :config, "#{field.label}: required")

      scheme not in ["https", "http"] or host(config["url"]) in [nil, ""] ->
        add_error(changeset, :config, "#{field.label}: must start with https:// and a host")

      scheme == "http" and !config["allow_http"] ->
        add_error(changeset, :config, "#{field.label}: plain http is not allowed for this source")

      true ->
        changeset
    end
  end

  defp refuse_http_with_secret(changeset) do
    if http_with_secret?(apply_changes(changeset)),
      do: add_error(changeset, :config, "A source with a secret can't allow plain http"),
      else: changeset
  end

  @doc "Whether a source allows plain http and has a secret, readable or not, which it could leak."
  @spec http_with_secret?(t()) :: boolean()
  def http_with_secret?(%__MODULE__{config: config, secrets: secrets}),
    do: config["allow_http"] == true and secrets != nil

  defp put_secrets(changeset, source, new) do
    moved? = not same_server?(get_field(changeset, :config)["url"], source.config["url"])

    cond do
      moved? -> put_change(changeset, :secrets, if(new == %{}, do: nil, else: new))
      new == %{} -> changeset
      true -> put_change(changeset, :secrets, Map.merge(source.secrets || %{}, new))
    end
  end

  @doc "Whether two URLs have the same host and port. Secrets stay with them."
  @spec same_server?(String.t() | nil, String.t() | nil) :: boolean()
  def same_server?(a, b), do: server(a) == server(b)

  defp server(url), do: {host(url), url && URI.parse(url).port}

  @doc "The host of a URL, in lower case."
  @spec host(String.t() | nil) :: String.t() | nil
  def host(nil), do: nil

  def host(url),
    do: url |> URI.parse() |> Map.fetch!(:host) |> then(&(&1 && String.downcase(&1)))

  @doc """
  Changes the settings of a source. The API root is found by a connection test, never set here:
  one in `config` is ignored, and the stored one stays while the URL does. A new URL or collection
  is a new feed: the cursor goes, and `feed_version` goes up, so a fetch of the old feed stops.
  Saving it raises `Ecto.StaleEntryError` if the feed changed since the
  source was read. A setting with an `:integer` range or `:options` in the connector's
  `config_schema/0` is a whole number in that range or one of those values, or absent. One with
  `:boolean` is `true` or absent.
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

    Enum.reduce(Connector.module(source.connector).config_schema(), changeset, &check_setting/2)
  end

  defp new_feed(source, config),
    do: source |> change(config: config, cursor: nil) |> optimistic_lock(:feed_version)

  defp check_setting(%{key: key, label: label, integer: first..last//_}, changeset) do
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

  defp check_setting(%{key: key, label: label, options: options}, changeset) do
    if get_field(changeset, :config)[key] in [nil | options],
      do: changeset,
      else: add_error(changeset, :config, "#{label}: one of #{Enum.join(options, ", ")}")
  end

  defp check_setting(%{key: key, label: label, boolean: true}, changeset) do
    config = get_field(changeset, :config)

    case config[key] do
      yes when yes in [true, "true"] ->
        put_change(changeset, :config, Map.put(config, key, true))

      no when no in [nil, false, "false"] ->
        put_change(changeset, :config, Map.delete(config, key))

      _other ->
        add_error(changeset, :config, "#{label}: yes or no")
    end
  end

  defp check_setting(_field, changeset), do: changeset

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
