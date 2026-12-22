defmodule Busybody.Sources.RefusedError do
  @moduledoc "A request that `Busybody.Sources.HTTP` did not send, with the reason."

  defexception [:reason]

  @impl true
  def message(%{reason: reason}), do: "refused: #{inspect(reason)}"
end
