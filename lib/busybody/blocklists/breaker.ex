defmodule Busybody.Blocklists.Breaker do
  @moduledoc """
  Decides whether a computed change of a blocklist is applied, or held for an admin.

  Its numbers leave out what a person did: own values, and those of a source that was withdrawn or
  restored. The changes of the last hour count together, and those of the last day, so that a bad fetch
  cannot come in slices.
  """

  alias Busybody.Blocklists.{Blocklist, Confirmed, Held}

  @confirmed_minutes 10
  @few_values 20

  @type void :: :late | :added | :removed

  @doc """
  `change` has the size after it, how many of those values come on purpose, and a digest of the others
  that it adds. `past` has the size of the list now, and the changes applied in the last hour and day.

  Also returns why what a person confirmed doesn't count: the list has another size than the filter
  was saved for, or why an acceptance is void.
  """
  @spec judge(Blocklist.t(), change :: map(), past :: map(), DateTime.t()) ::
          {:confirmed, nil} | {:usual, void() | nil} | {:held, void() | :other_size | nil}
  def judge(%Blocklist{} = blocklist, change, past, now) do
    case check(blocklist.confirmed, change, now) do
      :ok -> {:confirmed, nil}
      :other_size -> {:held, :other_size}
      void -> {if(trips?(blocklist, change, past, now), do: :held, else: :usual), void}
    end
  end

  defp check(nil, _change, _now), do: nil

  defp check(%Confirmed{digest: nil, size: size} = confirmed, change, now) do
    cond do
      late?(confirmed, now) -> nil
      becomes_empty?(confirmed, change) -> :other_size
      abs(change.size - change.on_purpose - size) > slack(size) -> :other_size
      true -> :ok
    end
  end

  defp check(%Confirmed{digest: digest, removed: removed} = confirmed, change, now) do
    cond do
      late?(confirmed, now) -> :late
      change.digest != digest -> :added
      becomes_empty?(confirmed, change) -> :removed
      change.removed > removed + slack(removed) -> :removed
      true -> :ok
    end
  end

  defp late?(confirmed, now),
    do: DateTime.diff(now, confirmed.at, :second) >= @confirmed_minutes * 60

  defp becomes_empty?(confirmed, change), do: change.size == 0 and confirmed.size > 0

  defp slack(number), do: max(div(number, 10), @few_values)

  defp trips?(_blocklist, %{added: 0, removed: 0}, _past, _now), do: false
  defp trips?(%Blocklist{held: %Held{filter_saved: true}}, _change, _past, _now), do: true
  defp trips?(_blocklist, %{size: 0}, _past, _now), do: true

  defp trips?(blocklist, change, past, now) do
    day = Blocklist.day_limits(blocklist)

    hour = %{
      growth: blocklist.max_growth,
      shrinking: blocklist.max_shrinking,
      added: blocklist.max_added
    }

    filling? = filling?(blocklist, now)
    new? = before(past.size, past.hour) == 0

    over?(hour, change, past.size, past.hour, filling? and new?) or
      over?(day, change, past.size, past.day, filling?)
  end

  defp over?(limits, change, size, counted, filling?) do
    before = before(size, counted)
    added = counted.added + change.added
    removed = counted.removed + change.removed
    had = if filling?, do: size + counted.removed, else: before

    added + removed >= @few_values and
      (added > limits.added or
         (not filling? and added * 100 > limits.growth * before) or
         removed * 100 > limits.shrinking * had)
  end

  # A value that was added, left and was put back by hand counts once for each.
  defp before(size, counted), do: max(size - counted.added + counted.removed, 0)

  defp filling?(%Blocklist{filling_until: until}, now),
    do: until == nil or DateTime.before?(now, until)
end
