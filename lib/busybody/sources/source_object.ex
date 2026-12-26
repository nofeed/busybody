defmodule Busybody.Sources.SourceObject do
  @moduledoc """
  A STIX object that a source sent. The latest version received replaces the others.

  One that names observables is kept here once, however many it names, and their reports refer to it
  with `reference/1`. One that busybody cannot map yet, such as an SDO other than an indicator, or a
  pattern that `stix` cannot read, has the reason.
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

  @doc "What a report keeps of its object: the id, and a digest that changes with the content."
  @spec reference(map()) :: %{String.t() => String.t()}
  def reference(%{"id" => id} = object) do
    digest = :crypto.hash(:sha256, JSON.encode!(object))
    %{"id" => id, "sha256" => Base.encode16(digest, case: :lower)}
  end
end
