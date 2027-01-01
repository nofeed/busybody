defmodule Busybody.Blocklists.PruneWorker do
  @moduledoc "Deletes old pulls and changes of the blocklists."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.{Blocklists, PrivateTask}
  alias Busybody.Blocklists.Versions

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      now = DateTime.utc_now()
      Blocklists.prune_pulls(now)
      Versions.prune(now)
      :ok
    end)
  end
end
