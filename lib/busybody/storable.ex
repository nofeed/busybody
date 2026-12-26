defmodule Busybody.Storable do
  @moduledoc "Refuses data that PostgreSQL can't store, before a query fails on it."

  import Ecto.Changeset, only: [validate_change: 3]

  @max_levels 1_000

  @spec check(term()) :: :ok | {:error, reason :: String.t()}
  def check(data) do
    cond do
      deeper?(data, @max_levels) -> {:error, "nested more than #{@max_levels} levels deep"}
      nul?(data) -> {:error, "with a NUL character"}
      true -> :ok
    end
  end

  @spec validate(Ecto.Changeset.t(), [atom()]) :: Ecto.Changeset.t()
  def validate(changeset, fields) do
    Enum.reduce(fields, changeset, fn field, changeset ->
      validate_change(changeset, field, &errors(&1, check(&2)))
    end)
  end

  defp errors(_field, :ok), do: []
  defp errors(field, {:error, _reason}), do: [{field, "has a character that can't be stored"}]

  defp deeper?(data, left) when is_map(data), do: data |> Map.values() |> deeper?(left)
  defp deeper?(data, 0) when is_list(data), do: true
  defp deeper?(data, left) when is_list(data), do: Enum.any?(data, &deeper?(&1, left - 1))
  defp deeper?(_data, _left), do: false

  defp nul?(data) when is_binary(data), do: String.contains?(data, <<0>>)
  defp nul?(data) when is_map(data), do: data |> Map.to_list() |> nul?()
  defp nul?(data) when is_list(data), do: Enum.any?(data, &nul?/1)
  defp nul?({key, value}), do: nul?(key) or nul?(value)
  defp nul?(_data), do: false
end
