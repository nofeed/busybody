defmodule Busybody.Extractor do
  @moduledoc """
  Finds indicators in text that a person typed or pasted.

  The implementation is chosen in config. `Busybody.Extractor.Simple` handles lists of values;
  one built on the `defang` library will replace it to handle whole reports.
  """

  alias Busybody.Intel.Normalise

  @type match :: %{type: Normalise.type(), value: String.t(), raw: String.t()}

  @callback extract(text :: String.t()) :: [match()]

  @implementation Application.compile_env!(:busybody, :extractor)

  @doc "Returns each indicator in the text once, in the order they appear."
  @spec extract(String.t()) :: [match()]
  defdelegate extract(text), to: @implementation
end
