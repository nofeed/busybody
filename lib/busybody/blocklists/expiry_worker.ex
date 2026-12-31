defmodule Busybody.Blocklists.ExpiryWorker do
  @moduledoc "Computes the blocklists that hold expired values, and deletes rows that left long ago."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.Blocklists.Versions
  alias Busybody.PrivateTask

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      now = DateTime.utc_now()
      Versions.prune(now)
      Versions.enqueue_expired(now)
    end)
  end
end
