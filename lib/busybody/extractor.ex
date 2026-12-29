defmodule Busybody.Extractor do
  @moduledoc """
  Reads lists of values that a person typed or pasted. `Busybody.Extractor.Defang` reads whole
  reports, for search.
  """

  alias Busybody.Intel.Normalise

  @doc """
  Returns each indicator in the text once, in the order they appear. A network written as one of
  its hosts counts as another value than the network.
  """
  @spec extract(String.t()) :: [Defang.Match.t()]
  def extract(text) do
    {matches, _invalid} = Defang.read_list(text, types: Normalise.types())
    Enum.uniq_by(matches, &{&1.type, &1.value, :host_bits in &1.tags})
  end

  @doc "Classifies the host in a network written as one of its hosts, such as `1.2.3.4/24`."
  def classify_host(network) do
    [host, _prefix] = network |> Defang.refang() |> String.split("/")
    Normalise.classify(host)
  end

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
