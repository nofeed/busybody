defmodule Busybody.Sources.FetchRun do
  @moduledoc "One attempt to fetch a source, and what came of it."

  use Ecto.Schema

  alias Busybody.Sources.Source

  @type t :: %__MODULE__{}

  schema "fetch_runs" do
    field :status, Ecto.Enum, values: [:running, :ok, :rate_limited, :failed]
    field :started_at, :utc_datetime_usec
    field :finished_at, :utc_datetime_usec
    field :new, :integer, default: 0
    field :updated, :integer, default: 0
    field :unchanged, :integer, default: 0
    field :rejected, :integer, default: 0
    field :without_stix_id, :integer, default: 0
    field :skipped, :integer, default: 0
    field :rejections, :map, default: %{}
    field :by_type, :map, default: %{}
    field :error, :map
    field :retry_at, :utc_datetime_usec

    belongs_to :source, Source
  end
end
