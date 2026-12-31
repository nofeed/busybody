defmodule Busybody.Extractor.Defang do
  @moduledoc """
  Finds indicators anywhere in a text, such as a pasted alert, with their positions.

  A plain domain with an unknown top-level domain, such as `dc01.internal`, is found only on a line
  that holds nothing but values.
  """

  alias Busybody.{Extractor, PrivateTask}
  alias Busybody.Intel.Normalise

  @doc """
  Finds the indicators, or gives up after `timeout` milliseconds.

  The text may be private, so a crash is logged without it.
  """
  @spec extract(String.t(), timeout()) ::
          {:ok, [Defang.Match.t()]} | {:error, :timeout | :crashed}
  def extract(text, timeout),
    do: PrivateTask.run("Reading a pasted text", timeout, fn -> extract(text) end)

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

  @doc """
  One part of what `extract/1` found: `size` different values, in the order of their first mentions.

  `mentions` has every match of these values, and `from` says where the text of the part starts. That
  text ends with the last value first mentioned in it, so it holds no value of a later part.
  """
  @spec part([Defang.Match.t()], pos_integer(), pos_integer()) :: %{
          values: [Defang.Match.t()],
          mentions: [Defang.Match.t()],
          from: non_neg_integer(),
          last?: boolean(),
          total: non_neg_integer()
        }
  def part(matches, number, size) do
    different = Enum.uniq_by(matches, &{&1.type, &1.value})
    total = length(different)
    values = Enum.slice(different, (number - 1) * size, size)
    from = if number == 1, do: 0, else: hd(values).start
    last? = number * size >= total
    keys = MapSet.new(values, &{&1.type, &1.value})

    mentions =
      Enum.filter(matches, fn match ->
        match.start >= from and (last? or match.start <= List.last(values).start) and
          {match.type, match.value} in keys
      end)

    %{values: values, mentions: mentions, from: from, last?: last?, total: total}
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
