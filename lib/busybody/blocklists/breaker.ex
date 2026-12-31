defmodule Busybody.Blocklists.Breaker do
  @moduledoc """
  Decides whether a computed change of a blocklist is applied, or held for an admin.

  Its numbers leave out what a person did: own values, and those of a source that was withdrawn or
  restored. The changes of the last hour count together, so that a bad fetch cannot come in slices.
  """

  alias Busybody.Blocklists.{Blocklist, Confirmed, Held}

  @confirmed_minutes 10
  @few_values 20

  @type void :: :late | :added | :removed

  @doc """
  `change` has the size after it, how many of those values come on purpose, and a digest of the others
  that it adds. `hour` has the size of the list now, and the changes applied in the last hour.

  Also returns why what a person confirmed doesn't count: the list has another size than the filter
  was saved for, or why an acceptance is void.
  """
  @spec judge(Blocklist.t(), change :: map(), hour :: map(), DateTime.t()) ::
          {:confirmed, nil} | {:usual, void() | nil} | {:held, void() | :other_size | nil}
  def judge(%Blocklist{} = blocklist, change, hour, now) do
    case check(blocklist.confirmed, change, now) do
      :ok -> {:confirmed, nil}
      :other_size -> {:held, :other_size}
      void -> {if(trips?(blocklist, change, hour, now), do: :held, else: :usual), void}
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

  defp trips?(_blocklist, %{added: 0, removed: 0}, _hour, _now), do: false
  defp trips?(%Blocklist{held: %Held{filter_saved: true}}, _change, _hour, _now), do: true
  defp trips?(_blocklist, %{size: 0}, _hour, _now), do: true

  defp trips?(blocklist, change, hour, now) do
    before = hour.size - hour.added + hour.removed
    added = hour.added + change.added
    removed = hour.removed + change.removed
    filling? = filling?(blocklist, before, now)
    had = if filling?, do: hour.added, else: before

    added + removed >= @few_values and
      (added > blocklist.max_added or
         (not filling? and added * 100 > blocklist.max_growth * before) or
         removed * 100 > blocklist.max_shrinking * had)
  end

  defp filling?(%Blocklist{filling_until: until}, before, now),
    do: before == 0 and (until == nil or DateTime.before?(now, until))
end
