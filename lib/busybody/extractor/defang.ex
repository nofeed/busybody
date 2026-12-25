defmodule Busybody.Extractor.Defang do
  @moduledoc """
  Finds indicators anywhere in a text, such as a pasted alert, with their positions.

  defang finds no domain with an unknown top-level domain, such as `dc01.internal`, in running
  text. On a line that holds nothing but values, each value counts whole: `evil.com.zz` is not
  `evil.com`.
  """

  require Logger

  alias Busybody.Extractor
  alias Busybody.Extractor.Simple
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
    found = Defang.extract(text, types: Normalise.types())
    # A URL may hold commas, which the list reader splits at.
    listed = text |> listed(found) |> apart(Enum.filter(found, &(&1.raw =~ ~r/[\s,]/u)))

    (listed ++ apart(found, listed))
    |> Enum.sort_by(& &1.start)
    |> Enum.flat_map(&with_host/1)
  end

  # The values that defang did not find whole, on lines of nothing but values.
  defp listed(text, found) do
    whole = MapSet.new(found, &{&1.start, &1.length})

    for [{start, length}] <- Regex.scan(~r/[^\r\n]+/, text, return: :index),
        match <- listed_on_line(binary_part(text, start, length), start, whole),
        do: match
  end

  defp listed_on_line(line, line_start, whole) do
    ~r/[^\s,]+/u
    |> Regex.scan(line, return: :index)
    |> Enum.reduce_while([], fn [{start, length}], matches ->
      position = {line_start + start, length}

      case position in whole || Simple.match(binary_part(line, start, length)) do
        true -> {:cont, matches}
        [match] -> {:cont, [positioned(match, position) | matches]}
        [] -> {:halt, []}
      end
    end)
    |> Enum.reverse()
  end

  defp positioned(%{raw: raw} = match, {start, length}) do
    struct!(
      Defang.Match,
      Map.merge(match, %{
        start: start,
        length: length,
        defanged: Defang.refang(raw) != raw
      })
    )
  end

  # The matches that overlap none of the others. Both lists are in order, and nothing in one list
  # overlaps its neighbours.
  defp apart([match | _] = matches, [other | others])
       when other.start + other.length <= match.start,
       do: apart(matches, others)

  defp apart([match | matches], [other | _] = others)
       when other.start < match.start + match.length,
       do: apart(matches, others)

  defp apart([match | matches], others), do: [match | apart(matches, others)]
  defp apart([], _others), do: []

  defp with_host(%Defang.Match{} = match) do
    if :host_bits in match.tags do
      {:ok, type, value, tags} = Extractor.classify_host(match.raw)
      [match, %{match | type: type, value: value, tags: tags}]
    else
      [match]
    end
  end
end
