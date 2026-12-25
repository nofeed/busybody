defmodule Busybody.PrivateTask do
  @moduledoc "Work on text that may be private, so a crash is logged without it."

  require Logger

  @doc "Runs `work`. An exception may hold the text, so only its module is logged, after `name`."
  @spec run(String.t(), (-> result)) :: {:ok, result} | {:error, :crashed} when result: term()
  def run(name, work) do
    {:ok, work.()}
  rescue
    error ->
      Logger.error("#{name} raised #{inspect(error.__struct__)}")
      {:error, :crashed}
  end
end
