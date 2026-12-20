defmodule Busybody.Intel.FalsePositive do
  @moduledoc "An organisation's decision that an observable is harmless, whatever the sources say."

  use Ecto.Schema

  alias Busybody.Accounts.{Organization, User}
  alias Busybody.Intel.Observable

  @type t :: %__MODULE__{}

  schema "false_positives" do
    belongs_to :organization, Organization
    belongs_to :observable, Observable
    belongs_to :user, User
    timestamps(type: :utc_datetime_usec, updated_at: false)
  end
end
