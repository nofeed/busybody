defmodule Busybody.Blocklists.Breaker do
  @moduledoc """
  Decides whether a computed change of a blocklist is applied, or held for an admin.

  Its numbers leave out what a person did: own values, and those of a source that was withdrawn or
  restored. The changes of the last hour count together, so that a bad fetch cannot come in slices.
  """

  alias Busybody.Blocklists.{Blocklist, Confirmed}

  @confirmed_minutes 10
  @few_values 20

  @type numbers :: %{
          :size => non_neg_integer(),
          :added => non_neg_integer(),
          :removed => non_neg_integer(),
          optional(:on_purpose) => non_neg_integer()
        }

  @doc """
  `change` has the size after it, and how many of those values come on purpose. `hour` has the size of
  the list now, and the changes applied in the last hour. `fetched_at` is when the last fetch ended.
  """
  @spec judge(Blocklist.t(), numbers(), numbers(), DateTime.t() | nil, DateTime.t()) ::
          :usual | :confirmed | :held
  def judge(%Blocklist{} = blocklist, change, hour, fetched_at, now) do
    case valid(blocklist.confirmed, fetched_at, now) do
      %Confirmed{} = confirmed -> if as_confirmed?(confirmed, change), do: :confirmed, else: :held
      nil -> if trips?(blocklist, change, hour), do: :held, else: :usual
    end
  end

  defp valid(nil, _fetched_at, _now), do: nil

  defp valid(%Confirmed{} = confirmed, fetched_at, now) do
    late? = DateTime.diff(now, confirmed.at, :second) >= @confirmed_minutes * 60
    # Another bad fetch of the same size must not pass.
    other_fetch? =
      confirmed.added != nil and fetched_at != nil and DateTime.after?(fetched_at, confirmed.at)

    if late? or other_fetch?, do: nil, else: confirmed
  end

  defp as_confirmed?(%Confirmed{size: size}, %{size: 0}), do: size == 0

  defp as_confirmed?(%Confirmed{added: nil, size: size}, change),
    do: abs(change.size - change.on_purpose - size) <= slack(size)

  defp as_confirmed?(%Confirmed{added: added, removed: removed}, change),
    do: change.added <= added + slack(added) and change.removed <= removed + slack(removed)

  defp slack(number), do: max(div(number, 10), @few_values)

  defp trips?(%Blocklist{version: 0, held: nil}, _change, _hour), do: false
  defp trips?(_blocklist, %{added: 0, removed: 0}, _hour), do: false
  defp trips?(_blocklist, %{size: 0}, _hour), do: true

  defp trips?(blocklist, change, hour) do
    before = hour.size - hour.added + hour.removed
    added = hour.added + change.added
    removed = hour.removed + change.removed

    added + removed >= @few_values and
      ((before > 0 and added * 100 > blocklist.max_growth * before) or
         removed * 100 > blocklist.max_shrinking * before or
         added > blocklist.max_added)
  end
end
