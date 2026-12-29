defmodule Busybody.PrivateTask do
  @moduledoc "Work whose crash is logged without the message, which may hold a value."

  require Logger

  @doc """
  Runs `work`. The message of an exception may hold the text, and so may the reason of an exit. Only
  the kind of crash is logged, after `name`, with the lines of busybody that led to it.
  """
  @spec run(String.t(), (-> result)) :: {:ok, result} | {:error, :crashed} when result: term()
  def run(name, work) do
    {:ok, work.()}
  rescue
    error ->
      log(name, error, __STACKTRACE__)
      {:error, :crashed}
  catch
    :exit, reason ->
      log(name, {:exit, reason}, __STACKTRACE__)
      {:error, :crashed}
  end

  @doc "Runs `work` as `run/2` does, in a task that is stopped after `timeout` milliseconds."
  @spec run(String.t(), timeout(), (-> result)) ::
          {:ok, result} | {:error, :timeout | :crashed}
        when result: term()
  def run(name, timeout, work) do
    task = Task.async(fn -> run(name, work) end)

    case Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      nil -> {:error, :timeout}
    end
  end

  @doc """
  Runs the `work` of a job. A crash is logged as in `run/2`, and is an error that Oban can store: it
  would keep the message of an exception. When Oban itself stops the job, it still ends at once.
  """
  @spec run_job(module(), (-> Oban.Worker.result())) :: Oban.Worker.result()
  def run_job(worker, work) do
    work.()
  rescue
    error -> {:error, log(inspect(worker), error, __STACKTRACE__)}
  catch
    :exit, reason -> {:error, log(inspect(worker), {:exit, reason}, __STACKTRACE__)}
  end

  @doc "Logs a crash after `name`, and returns the text that describes it."
  @spec log(String.t(), Exception.t() | {:exit, term()}, Exception.stacktrace()) :: String.t()
  def log(name, crash, stacktrace) do
    text = describe(crash, stacktrace)
    Logger.error("#{name} raised #{text}")
    text
  end

  @doc "What `describe/1` says, and the lines of busybody that led to it, without arguments."
  @spec describe(Exception.t() | {:exit, term()}, Exception.stacktrace()) :: String.t()
  def describe(crash, stacktrace), do: describe(crash) <> places(stacktrace)

  @doc """
  What kind of exception or exit it is, without its message or reason. A call that times out exits
  with its arguments.
  """
  @spec describe(Exception.t() | {:exit, term()}) :: String.t()
  def describe({:exit, {%{__exception__: true} = error, _stacktrace}}),
    do: "exit, " <> describe(error)

  def describe({:exit, {reason, _details}}) when is_atom(reason), do: "exit, #{reason}"
  def describe({:exit, reason}) when is_atom(reason), do: "exit, #{reason}"
  def describe({:exit, _reason}), do: "exit"
  def describe(%Postgrex.Error{postgres: %{code: code}}), do: "Postgrex.Error, #{code}"
  def describe(error), do: inspect(error.__struct__)

  defp places(stacktrace) do
    places =
      for {module, function, arity, location} <- stacktrace,
          module != __MODULE__ and Application.get_application(module) == :busybody,
          do: Exception.format_mfa(module, function, arity(arity)) <> line(location[:line])

    if places == [], do: "", else: " at " <> Enum.join(places, ", ")
  end

  defp line(nil), do: ""
  defp line(line), do: ":#{line}"

  # The arguments can stand in place of the arity.
  defp arity(arguments) when is_list(arguments), do: length(arguments)
  defp arity(arity), do: arity
end
