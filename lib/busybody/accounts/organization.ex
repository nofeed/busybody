defmodule Busybody.Accounts.Organization do
  @moduledoc "The company an instance belongs to. Phase 1 has exactly one."

  use Ecto.Schema

  @type t :: %__MODULE__{}

  schema "organizations" do
    field :name, :string
    timestamps(type: :utc_datetime_usec)
  end
end
