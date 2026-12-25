defmodule Busybody.Extractor.Defang do
  @moduledoc """
  Finds indicators anywhere in a text, such as a pasted alert, with their positions.

  A plain domain with an unknown top-level domain, such as `dc01.internal`, is found only on a line
  that holds nothing but values.
  """

  require Logger

  alias Busybody.Extractor
  alias Busybody.Intel.Normalise

  @doc """
  Finds the indicators, or gives up after `timeout` milliseconds.

  The text may be private, so a crash is logged without it.
  """
  @spec extract(String.t(), timeout()) ::
          {:ok, [Defang.Match.t()]} | {:error, :timeout | :crashed}
  def extract(text, timeout) do
    task = Task.async(fn -> safely(fn -> extract(text) end) end)

    case Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      nil -> {:error, :timeout}
    end
  end

  defp safely(extract) do
    {:ok, extract.()}
  rescue
    error ->
      Logger.error("Reading a pasted text raised #{inspect(error.__struct__)}")
      {:error, :crashed}
  end

  @doc """
  Every indicator in valid UTF-8 text, in order. A network written as one of its hosts, such as
  `1.2.3.4/24`, comes with that host.
  """
  @spec extract(String.t()) :: [Defang.Match.t()]
  def extract(text) do
    text
    |> Defang.extract(types: Normalise.types(), lists: true)
    |> Enum.flat_map(&with_host/1)
  end

  defp with_host(%Defang.Match{} = match) do
    if :host_bits in match.tags do
      {:ok, type, value, tags} = Extractor.classify_host(match.raw)
      [match, %{match | type: type, value: value, tags: tags}]
    else
      [match]
    end
  end
end
