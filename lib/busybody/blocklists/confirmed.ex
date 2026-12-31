defmodule Busybody.Blocklists.Confirmed do
  @moduledoc """
  What a person saw and confirmed at `at`: the size of the blocklist, and for a held change also how
  many values it adds and removes. For the next computation only.
  """

  use Ecto.Schema

  @type t :: %__MODULE__{}

  @primary_key false
  embedded_schema do
    field :at, :utc_datetime_usec
    field :size, :integer
    field :added, :integer
    field :removed, :integer
  end
end
