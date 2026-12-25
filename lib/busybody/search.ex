defmodule Busybody.Search do
  @moduledoc """
  Looks up the values a person searched for.

  The implementation is chosen in config, so that a search engine can take over from PostgreSQL.
  """

  alias Busybody.Extractor
  alias Busybody.Intel.Observable

  @typedoc """
  A known observable, and the searched value that led to it: the value itself, an address or
  network inside it (`:contains`), or a network around it (`:inside`).
  """
  @type known :: %{
          observable: Observable.t(),
          relation: :exact | {:contains, String.t()} | {:inside, String.t()},
          known_ips: non_neg_integer()
        }
  @typedoc "A searched value that no source reports, alone or as part of a network."
  @type missing :: %{match: Extractor.match(), known_ips: non_neg_integer()}
  @typedoc "A searched value that no source reports, and the known network around it."
  @type covered :: %{match: Extractor.match(), network: Observable.t()}
  @type result :: %{known: [known()], covered: [covered()], missing: [missing()]}

  @callback lookup([Extractor.match()], now :: DateTime.t()) :: result()

  @implementation Application.compile_env!(:busybody, :search)

  @doc """
  Finds the observables for the values, scored as of `now`.

  `known_ips` counts the known addresses inside a searched network. Only those with the highest
  scores are returned.
  """
  @spec lookup([Extractor.match()], DateTime.t()) :: result()
  defdelegate lookup(matches, now), to: @implementation
end
