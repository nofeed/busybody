defmodule Busybody.Sources.Source do
  @moduledoc "A feed, how often to fetch it, and the defaults for what it reports."

  use Ecto.Schema

  alias Busybody.EncryptedMap
  alias Busybody.Intel.{Normalise, TLP}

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
    field :terms_accepted_at, :utc_datetime_usec
    field :next_fetch_at, :utc_datetime_usec
    field :failures, :integer, default: 0

    timestamps(type: :utc_datetime_usec)
  end
end
