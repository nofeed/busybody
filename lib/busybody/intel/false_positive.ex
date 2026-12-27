defmodule Busybody.Intel.FalsePositive do
  @moduledoc "Somebody's decision that an observable is harmless, whatever the sources say."

  use Ecto.Schema

  import Ecto.Query

  alias Busybody.Accounts.User
  alias Busybody.Intel.Observable

  @type t :: %__MODULE__{}

  schema "false_positives" do
    belongs_to :observable, Observable
    belongs_to :user, User
    timestamps(type: :utc_datetime_usec, updated_at: false)
  end

  @doc "The addresses and networks marked. Blocking a network that contains one would block it too."
  @spec addresses() :: Ecto.Query.t()
  def addresses,
    do:
      from(f in __MODULE__,
        join: o in assoc(f, :observable),
        where: not is_nil(o.ip),
        select: o.ip
      )
end
