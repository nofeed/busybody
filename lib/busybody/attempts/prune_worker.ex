defmodule Busybody.Attempts.PruneWorker do
  @moduledoc "Deletes the counts of attempts that are older than a day."

  use Oban.Worker, queue: :default, max_attempts: 1

  @impl true
  def perform(_job) do
    Busybody.Attempts.prune()
    :ok
  end
end
