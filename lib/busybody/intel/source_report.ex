defmodule Busybody.Intel.SourceReport do
  @moduledoc "What one source says about one observable."

  use Ecto.Schema

  alias Busybody.Intel.{Observable, TLP}
  alias Busybody.Sources.Source

  @type t :: %__MODULE__{}

  schema "source_reports" do
    field :confidence, :integer
    field :tlp, Ecto.Enum, values: TLP.levels()
    field :labels, {:array, :string}, default: []
    field :description, :string
    field :raw, :map
    field :first_seen, :utc_datetime_usec
    field :last_seen, :utc_datetime_usec
    field :expires_at, :utc_datetime_usec

    belongs_to :observable, Observable
    belongs_to :source, Source
    timestamps(type: :utc_datetime_usec)
  end
end
