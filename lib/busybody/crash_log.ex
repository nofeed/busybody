defmodule Busybody.CrashLog do
  @moduledoc """
  Keeps what a crashed process held out of the log. A page holds pasted text, and the form of a source
  its password.
  """

  alias Busybody.PrivateTask

  @doc "Replaces the text of every crash that is logged from now on."
  @spec install!() :: :ok
  def install! do
    # Elixir's own filter must come first: it finds the reason of a crash. The logger's function to
    # add one puts it before.
    %{filters: filters} = :logger.get_primary_config()
    ours = [{__MODULE__, {&filter/2, []}}]
    :ok = :logger.set_primary_config(:filters, List.keydelete(filters, __MODULE__, 0) ++ ours)

    # It logs the message of a page that crashes as it opens. The page logs its crash itself.
    :ok = Logger.put_module_level(Phoenix.Channel.Server, :none)
  end

  @doc false
  def filter(%{meta: %{crash_reason: {reason, stacktrace}}} = event, _config),
    do: %{event | msg: {:string, "Crashed: " <> PrivateTask.describe(crash(reason), stacktrace)}}

  def filter(_event, _config), do: :ignore

  defp crash(%{__exception__: true} = error), do: error
  defp crash(reason), do: {:exit, reason}
end
