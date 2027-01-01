defmodule Busybody.Blocklists.Version do
  @moduledoc "A change of the values on a blocklist: what caused it, and how many came and left."

  use Ecto.Schema

  alias Busybody.Blocklists.{Blocklist, Cause}

  @type t :: %__MODULE__{}

  schema "blocklist_versions" do
    field :number, :integer
    field :causes, {:array, Ecto.Enum}, values: Cause.all()

    field :size, :integer
    field :added, :integer
    field :removed, :integer
    # Of these, what the breaker counts: not what a person did or accepted.
    field :counted_added, :integer
    field :counted_removed, :integer
    belongs_to :blocklist, Blocklist
    timestamps(type: :utc_datetime_usec, updated_at: false)
  end
end
