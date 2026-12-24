defmodule Busybody.Extractor do
  @moduledoc """
  Finds indicators in text that a person typed or pasted.

  The implementation is chosen in config. `Busybody.Extractor.Simple` handles lists of values;
  one built on the `defang` library will replace it to handle whole reports.
  """

  alias Busybody.Intel.Normalise

  @type match :: %{
          type: Normalise.type(),
          value: String.t(),
          raw: String.t(),
          tags: [Normalise.tag()]
        }

  @callback extract(text :: String.t()) :: [match()]

  @implementation Application.compile_env!(:busybody, :extractor)

  @doc "Returns each indicator in the text once, in the order they appear."
  @spec extract(String.t()) :: [match()]
  defdelegate extract(text), to: @implementation

  @doc "Refuses a network written as one of its hosts, such as `1.2.3.4/24`: it may mean the host."
  @spec check_host_bits([%{optional(:tags) => [Normalise.tag()], optional(atom()) => term()}]) ::
          :ok | {:error, {:host_bits, pasted :: String.t(), network :: String.t()}}
  def check_host_bits(values) do
    Enum.find_value(values, :ok, fn value ->
      if :host_bits in Map.get(value, :tags, []),
        do: {:error, {:host_bits, Defang.refang(value.raw), value.value}}
    end)
  end
end
