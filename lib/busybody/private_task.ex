defmodule Busybody.PrivateTask do
  @moduledoc "Work whose crash is logged without the message, which may hold a value."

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
      log(name, error)
      {:error, :crashed}
  end

  @doc """
  Runs the `work` of a job. A crash is logged as in `run/2`, and is an error that Oban can store: it
  would keep the message of an exception.
  """
  @spec run_job(module(), (-> Oban.Worker.result())) :: Oban.Worker.result()
  def run_job(worker, work) do
    work.()
  rescue
    error -> {:error, log(inspect(worker), error)}
  end

  defp log(name, error) do
    type = describe(error)
    Logger.error("#{name} raised #{type}")
    type
  end

  @doc "What kind of exception it is, without its message."
  @spec describe(Exception.t()) :: String.t()
  def describe(%Postgrex.Error{postgres: %{code: code}}), do: "Postgrex.Error, #{code}"
  def describe(error), do: inspect(error.__struct__)
end
