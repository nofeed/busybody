defmodule Busybody.Intel.RescoreWorker do
  @moduledoc "Lowers the stored scores as reports age, so that blocklists follow."

  use Oban.Worker,
    queue: :default,
    max_attempts: 1,
    unique: [period: :infinity, states: :incomplete]

  alias Busybody.Intel

  @impl true
  def perform(_job), do: Intel.rescore(DateTime.utc_now())
end
