defmodule Busybody.Sources.Connectors.AbuseCh do
  @moduledoc """
  What the abuse.ch services share: the Auth-Key, the response envelope, dates and terms.

  Commercial use "may require a paid subscription" (https://abuse.ch/terms-of-use/), so the
  sources stay off until an admin accepts the terms. Keys come from https://auth.abuse.ch/.

  The fair use principles (section 3 of the terms) limit queries to what is "reasonably expected
  for non-commercial or non-profit purposes", without a number. The only one published is for the
  dumps of URLhaus: "Please do not fetch it more often than every 5 minutes"
  (https://urlhaus.abuse.ch/api/). The default intervals, 15 and 30 minutes, stay well above it.
  """

  alias Busybody.Sources.{Connector, HTTP, Source}

  @spec config_schema() :: [Connector.field()]
  def config_schema, do: [%{key: "auth_key", label: "Auth-Key", secret: true}]

  @spec terms() :: Connector.terms()
  def terms do
    %{
      url: "https://abuse.ch/terms-of-use/",
      notice:
        "Organisations that gain commercially from this data and don't contribute much to it " <>
          "are sent to a paid version. Contributors keep free access.",
      notice_url: "https://abuse.ch/blog/creating-sustainability-for-abuse-ch-and-its-community/"
    }
  end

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

  @doc """
  Checks a record before it is read: each of `strings` is a string, each of `optional` a string or
  missing, and `"tags"` a list of strings or missing. Anything else is `unknown/0`.
  """
  @spec check(term(), [String.t()], [String.t()]) :: :ok | {:error, String.t()}
  def check(%{} = record, strings, optional) do
    tags = record["tags"] || []

    if Enum.all?(strings, &is_binary(record[&1])) and
         Enum.all?(optional, &(is_nil(record[&1]) or is_binary(record[&1]))) and
         is_list(tags) and Enum.all?(tags, &is_binary/1),
       do: :ok,
       else: unknown()
  end

  def check(_record, _strings, _optional), do: unknown()

  @doc "Reads `2026-12-20 03:54:11`, with or without ` UTC` after it. Anything else is `unknown/0`."
  @spec time(term()) :: {:ok, DateTime.t()} | {:error, String.t()}
  def time(<<date_time::binary-size(19), _utc::binary>>) do
    case DateTime.from_iso8601(date_time <> ".000000Z") do
      {:ok, time, 0} -> {:ok, time}
      {:error, _reason} -> unknown()
    end
  end

  def time(_other), do: unknown()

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
