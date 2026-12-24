defmodule Busybody.Extractor.Simple do
  @moduledoc """
  Reads values separated by whitespace or commas, undoing the common ways of defanging them.
  """

  @behaviour Busybody.Extractor

  alias Busybody.Intel.Normalise

  @impl true
  def extract(text) do
    # Text that is not UTF-8 could not be split; its broken bytes become U+FFFD.
    text
    |> String.replace_invalid()
    |> String.split(~r/[\s,]+/u, trim: true)
    |> Enum.flat_map(&match/1)
    |> Enum.uniq_by(&{&1.type, &1.value, &1.tags})
  end

  @doc "The one value that the text is, or nothing."
  def match(raw) do
    case raw |> Defang.refang() |> Normalise.classify() do
      {:ok, type, value, tags} -> [%{type: type, value: value, raw: raw, tags: tags}]
      {:error, :invalid} -> []
    end
  end
end
