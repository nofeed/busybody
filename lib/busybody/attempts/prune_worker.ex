defmodule Busybody.Attempts.PruneWorker do
  @moduledoc "Deletes the counts of attempts that are older than a day."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.{Attempts, PrivateTask}

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      Attempts.prune()
      :ok
    end)
  end
end
