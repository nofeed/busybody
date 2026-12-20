defmodule Busybody.Audit.Event do
  @moduledoc "One recorded action. `actor` keeps the email address, in case the user is deleted."

  use Ecto.Schema

  @type t :: %__MODULE__{}

  schema "audit_events" do
    field :organization_id, :integer
    field :user_id, :integer
    field :actor, :string
    field :action, :string
    field :subject, :string
    field :details, :map, default: %{}
    timestamps(type: :utc_datetime_usec, updated_at: false)
  end
end
