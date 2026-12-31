defmodule Busybody.Blocklists.Held do
  @moduledoc """
  A change of a blocklist that waits for an admin: how many values it would add and remove, and the
  size after it. `expected` is the size that a person confirmed, when the change differs from that.
  """

  use Ecto.Schema

  alias Busybody.Blocklists.Cause

  @type t :: %__MODULE__{}

  @primary_key false
  embedded_schema do
    field :since, :utc_datetime_usec
    field :computed_at, :utc_datetime_usec
    field :causes, {:array, Ecto.Enum}, values: Cause.all()
    field :size, :integer
    field :added, :integer
    field :removed, :integer
    field :expected, :integer
  end
end
