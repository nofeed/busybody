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
         {:ok, chunks} <- HTTP.request([{:headers, [{"auth-key", key}]} | options]) do
      chunks |> Enum.to_list() |> IO.iodata_to_binary() |> JSON.decode() |> records(records_key)
    end
  end

  @doc "What `to_reports/1` returns for a record of a shape the connector does not know."
  @spec unknown() :: {:error, String.t()}
  def unknown, do: {:error, "of an unknown shape"}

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

  defp records({:ok, %{"query_status" => "ok"} = body}, key)
       when is_list(:erlang.map_get(key, body)),
       do: {:ok, Map.fetch!(body, key)}

  defp records({:ok, %{"query_status" => "no_results"}}, _key), do: {:ok, []}
  defp records(_other, _key), do: {:error, :unexpected_response}
end
