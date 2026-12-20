defmodule Busybody.Intel.TLP do
  @moduledoc "Traffic Light Protocol 2.0 markings, from the least to the most restricted."

  @levels [:clear, :green, :amber, :amber_strict, :red]

  @type t :: :clear | :green | :amber | :amber_strict | :red

  @spec levels() :: [t()]
  def levels, do: @levels

  @doc "The markings that are no more restricted than this one."
  @spec up_to(t()) :: [t(), ...]
  def up_to(level), do: Enum.take_while(@levels, &(&1 != level)) ++ [level]

  @doc "The marking to use for something built from parts with these markings."
  @spec strictest([t(), ...]) :: t()
  def strictest([_ | _] = levels),
    do: Enum.max_by(levels, fn tlp -> Enum.find_index(@levels, &(&1 == tlp)) end)
end
