defmodule Busybody.Blocklists.Entry do
  @moduledoc "A value a person always wants on a blocklist (`include`), or never (`exclude`)."

  use Ecto.Schema

  alias Busybody.Blocklists.Blocklist
  alias Busybody.Intel.{Indicator, Inet}

  @type t :: %__MODULE__{}

  schema "blocklist_entries" do
    field :kind, Ecto.Enum, values: [:include, :exclude]
    field :type, Ecto.Enum, values: Indicator.types()
    field :value, :string
    field :ip, Inet

    belongs_to :blocklist, Blocklist
    timestamps(type: :utc_datetime_usec)
  end
end
