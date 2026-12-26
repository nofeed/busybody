defmodule Busybody.Sources.Scheduler do
  @moduledoc "Enqueues a fetch for every source that is due. Runs each minute."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.{PrivateTask, Sources}

  @impl true
  def perform(_job) do
    PrivateTask.run_job(__MODULE__, fn ->
      DateTime.utc_now() |> Sources.list_due() |> Enum.each(&Sources.enqueue_fetch/1)
    end)
  end
end
