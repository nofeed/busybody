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
    # The record, or for a STIX object `Busybody.Sources.SourceObject.reference/1`.
    field :raw, :map
    # The source names the value only together with another condition, such as a port, so it
    # may be harmless alone. Blocklists never serve a value on such reports alone.
    field :partial, :boolean, default: false
    field :first_seen, :utc_datetime_usec
    field :last_seen, :utc_datetime_usec
    field :expires_at, :utc_datetime_usec
    # When the value was found to be gone from a whole list. A report that comes back has none.
    field :left_at, :utc_datetime_usec

    belongs_to :observable, Observable
    belongs_to :source, Source
    timestamps(type: :utc_datetime_usec)
  end
end
