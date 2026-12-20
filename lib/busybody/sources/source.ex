defmodule Busybody.Sources.Source do
  @moduledoc "A feed, how often to fetch it, and the defaults for what it reports."

  use Ecto.Schema

  alias Busybody.Accounts.Organization
  alias Busybody.Intel.TLP

  @type t :: %__MODULE__{}

  schema "sources" do
    field :name, :string
    field :connector, :string
    field :config, :map, default: %{}
    field :interval_minutes, :integer
    field :enabled, :boolean, default: false
    field :confidence, :integer
    field :tlp, Ecto.Enum, values: TLP.levels(), default: :clear
    field :ttl_days, :integer

    belongs_to :organization, Organization
    timestamps(type: :utc_datetime_usec)
  end
end
