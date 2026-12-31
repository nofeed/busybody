defmodule Busybody.Blocklists.Confirmed do
  @moduledoc """
  What a person saw and confirmed at `at`, for the next computation only: the size of the blocklist,
  and for a held change also a digest of the values it adds and how many it removes.
  """

  use Ecto.Schema

  @type t :: %__MODULE__{}

  @primary_key false
  embedded_schema do
    field :at, :utc_datetime_usec
    field :size, :integer
    field :digest, :string
    field :removed, :integer
  end
end
