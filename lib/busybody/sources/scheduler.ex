defmodule Busybody.Sources.Scheduler do
  @moduledoc "Enqueues a fetch for every source that is due. Runs each minute."

  use Oban.Worker, queue: :default, max_attempts: 1

  alias Busybody.Sources

  @impl true
  def perform(_job) do
    DateTime.utc_now() |> Sources.list_due() |> Enum.each(&Sources.enqueue_fetch/1)
  end
end
