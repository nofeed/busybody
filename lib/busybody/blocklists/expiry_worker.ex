defmodule Busybody.Blocklists.ExpiryWorker do
  @moduledoc "Computes the blocklists that hold expired values."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.Blocklists.Versions
  alias Busybody.PrivateTask

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      Versions.enqueue_expired(DateTime.utc_now())
    end)
  end
end
