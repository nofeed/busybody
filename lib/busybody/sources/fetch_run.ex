defmodule Busybody.Sources.FetchRun do
  @moduledoc "One attempt to fetch a source, and what came of it."

  use Ecto.Schema

  import Ecto.Query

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

    # How many values left a whole list. Only a full read has it, so nil means that the run was none.
    field :left, :integer

    # Set when a read had less than half of the values that count: how many counted, and how many it
    # had. It is a full read only once an admin accepts it.
    field :shrunk_from, :integer
    field :shrunk_to, :integer
    field :rejections, :map, default: %{}
    field :by_type, :map, default: %{}
    field :error, :map
    field :retry_at, :utc_datetime_usec

    belongs_to :source, Source
  end

  @spec running() :: Ecto.Query.t()
  def running, do: from(r in __MODULE__, where: r.status == :running)

  @doc "Whether the run, or its counts, had records and every one was rejected."
  @spec all_rejected?(t() | Busybody.Intel.counts()) :: boolean()
  def all_rejected?(run),
    do: run.rejected > 0 and run.new + run.updated + run.unchanged + run.skipped == 0

  @doc "Whether the run read nothing at all."
  @spec empty?(t()) :: boolean()
  def empty?(run),
    do: run.new + run.updated + run.unchanged + run.skipped + run.rejected == 0
end
