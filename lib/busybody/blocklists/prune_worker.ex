defmodule Busybody.Blocklists.PruneWorker do
  @moduledoc "Deletes old pulls of the blocklists."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.{Blocklists, PrivateTask}

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      Blocklists.prune_pulls(DateTime.utc_now())
      :ok
    end)
  end
end
