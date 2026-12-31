defmodule Busybody.Blocklists.ComputeWorker do
  @moduledoc """
  Computes what is on a blocklist, after something changed. Only a job that still waits makes another
  needless: one that runs may have read before the last change.
  """

  use Oban.Worker,
    queue: :default,
    max_attempts: 5,
    unique: [
      period: :infinity,
      keys: [:blocklist_id],
      states: [:available, :scheduled, :retryable, :suspended]
    ]

  import Ecto.Query

  alias Busybody.Blocklists.{Blocklist, Versions}
  alias Busybody.PrivateTask

  @impl true
  def perform(%Oban.Job{args: %{"blocklist_id" => id, "cause" => cause}}) do
    PrivateTask.run_job(__MODULE__, fn ->
      Versions.compute(
        where(Blocklist, id: ^id),
        String.to_existing_atom(cause),
        DateTime.utc_now()
      )
    end)
  end
end
