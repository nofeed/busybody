defmodule Busybody.Sources.SourceObject do
  @moduledoc """
  A STIX object that a source sent and busybody cannot map yet, such as an SDO other than an
  indicator, or a pattern that `stix` cannot read. The latest version received replaces the others.
  """

  use Ecto.Schema

  alias Busybody.Sources.Source

  @type t :: %__MODULE__{}

  schema "source_objects" do
    field :stix_id, :string
    field :type, :string
    field :reason, :string
    field :raw, :map

    belongs_to :source, Source

    timestamps(type: :utc_datetime_usec)
  end
end
