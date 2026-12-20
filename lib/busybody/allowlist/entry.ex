defmodule Busybody.Allowlist.Entry do
  @moduledoc "A value that never goes on a blocklist. `preset` marks the ones that ship with busybody."

  use Ecto.Schema

  alias Busybody.Intel.{Indicator, Inet}

  @type t :: %__MODULE__{}

  schema "allowlist_entries" do
    field :type, Ecto.Enum, values: Indicator.types()
    field :value, :string
    field :ip, Inet
    field :name, :string
    field :preset, :boolean
    timestamps(type: :utc_datetime_usec)
  end
end
