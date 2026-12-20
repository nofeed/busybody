defmodule Busybody.Sources.Connectors.AbuseCh do
  @moduledoc """
  What the abuse.ch services share: the Auth-Key, the response envelope, dates and terms.

  Commercial use "may require a paid subscription" (https://abuse.ch/terms-of-use/), so the
  sources stay off until an admin accepts the terms. Keys come from https://auth.abuse.ch/.
  """

  alias Busybody.Sources.{Connector, HTTP, Source}

  @spec config_schema() :: [Connector.field()]
  def config_schema, do: [%{key: "auth_key", label: "Auth-Key", secret: true}]

  @spec terms_url() :: String.t()
  def terms_url, do: "https://abuse.ch/terms-of-use/"

  @doc "Makes a request and returns the list of records under `records_key`."
  @spec request(Source.t(), String.t(), keyword()) ::
          {:ok, [map()]} | {:error, Connector.reason()}
  def request(%Source{} = source, records_key, options) do
    with {:ok, key} <- auth_key(source),
         options = Keyword.merge(options, headers: [{"auth-key", key}], decode_body: false),
         {:ok, response} <- HTTP.request(options),
         {:ok, body} <- JSON.decode(response.body) do
      records(body, records_key)
    else
      {:error, reason}
      when reason == :missing_key or
             elem(reason, 0) in [:http_status, :rate_limited, :unreachable] ->
        {:error, reason}

      {:error, _not_json} ->
        {:error, :unexpected_response}
    end
  end

  @doc "Reads `2026-12-20 03:54:11`, with or without ` UTC` after it."
  @spec time(String.t()) :: DateTime.t()
  def time(<<date_time::binary-size(19), _utc::binary>>) do
    {:ok, time, 0} = DateTime.from_iso8601(date_time <> ".000000Z")
    time
  end

  defp auth_key(%Source{secrets: %{"auth_key" => key}}) when key not in [nil, ""], do: {:ok, key}

  defp auth_key(_source) do
    case Application.get_env(:busybody, :abusech_auth_key) do
      key when key not in [nil, ""] -> {:ok, key}
      _ -> {:error, :missing_key}
    end
  end

  defp records(%{"query_status" => "ok"} = body, key) when is_list(:erlang.map_get(key, body)),
    do: {:ok, Map.fetch!(body, key)}

  defp records(%{"query_status" => "no_results"}, _key), do: {:ok, []}
  defp records(_body, _key), do: {:error, :unexpected_response}
end
