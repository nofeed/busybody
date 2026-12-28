defmodule Busybody.Intel.RescoreSourceWorker do
  @moduledoc """
  Scores again what a source reports, after it was withdrawn or restored.

  A job that already runs may have passed some values before the last change, so only one that still
  waits makes another needless. It tries again after a crash, because the nightly rescore skips
  values that count nothing.
  """

  use Oban.Worker,
    queue: :default,
    max_attempts: 5,
    unique: [
      period: :infinity,
      keys: [:source_id],
      states: [:available, :scheduled, :retryable, :suspended]
    ]

  alias Busybody.{Intel, PrivateTask}

  @impl true
  def perform(%Oban.Job{args: %{"source_id" => id}}),
    do: PrivateTask.run_job(__MODULE__, fn -> Intel.rescore_source(id, DateTime.utc_now()) end)
end
