defmodule Busybody.PrivateTask do
  @moduledoc "Work on text that may be private, so a crash is logged without it."

  require Logger

  @doc """
  Runs `work`. The message of an exception may hold the text, so only its module is logged, after
  `name`, with the error code if it comes from PostgreSQL.
  """
  @spec run(String.t(), (-> result)) :: {:ok, result} | {:error, :crashed} when result: term()
  def run(name, work) do
    {:ok, work.()}
  rescue
    error ->
      Logger.error("#{name} raised #{describe(error)}")
      {:error, :crashed}
  end

  @doc "What kind of exception it is, without its message."
  @spec describe(Exception.t()) :: String.t()
  def describe(%Postgrex.Error{postgres: %{code: code}}), do: "Postgrex.Error, #{code}"
  def describe(error), do: inspect(error.__struct__)
end
