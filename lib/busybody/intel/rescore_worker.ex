defmodule Busybody.Intel.RescoreWorker do
  @moduledoc "Lowers the stored scores as reports age, so that blocklists follow."

  use Oban.Worker,
    queue: :default,
    max_attempts: 1,
    unique: [period: :infinity, states: :incomplete]

  alias Busybody.{Intel, PrivateTask}

  @impl true
  def perform(_job),
    do: PrivateTask.run_job(__MODULE__, fn -> Intel.rescore(DateTime.utc_now()) end)
end
