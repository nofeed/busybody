defmodule Busybody.Sources.FetchWorker do
  @moduledoc """
  Fetches one source. A source has at most one job at a time, so its runs never overlap.

  A failed fetch is a normal result, recorded on the run. Only a bug makes the job itself fail.
  A job whose source was disabled after it was queued is cancelled without a run.
  """

  use Oban.Worker,
    queue: :fetch,
    max_attempts: 1,
    unique: [period: :infinity, keys: [:source_id], states: :incomplete]

  alias Busybody.{PrivateTask, Sources}
  alias Busybody.Sources.Source

  # Well below the lifeline's hour in the Oban config, so a running fetch is never rescued. A
  # stopped fetch goes on from its saved cursor the next time.
  @impl true
  def timeout(_job), do: :timer.minutes(30)

  @impl true
  def perform(%Oban.Job{args: %{"source_id" => id}}),
    do: PrivateTask.run_job(__MODULE__, fn -> fetch(Sources.get(id)) end)

  defp fetch(nil), do: {:cancel, :source_deleted}
  defp fetch(%Source{enabled: false}), do: {:cancel, :source_disabled}
  defp fetch(source), do: with(%{} <- Sources.fetch(source, DateTime.utc_now()), do: :ok)
end
