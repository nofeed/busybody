defmodule Busybody.Sources.HTTP do
  @moduledoc "HTTP requests to feeds, with failures as `t:Busybody.Sources.Connector.reason/0`."

  alias Busybody.Sources.Connector

  @doc "Makes a request. Nothing is retried here: the scheduler decides when to try again."
  @spec request(keyword()) :: {:ok, Req.Response.t()} | {:error, Connector.reason()}
  def request(options) do
    [retry: false, receive_timeout: 60_000, user_agent: "busybody"]
    |> Keyword.merge(Application.get_env(:busybody, :req_options, []))
    |> Req.new()
    |> Req.request(options)
    |> case do
      {:ok, %Req.Response{status: 200} = response} ->
        {:ok, response}

      {:ok, %Req.Response{status: 429} = response} ->
        {:error, {:rate_limited, retry_after(response)}}

      {:ok, %Req.Response{status: status}} ->
        {:error, {:http_status, status}}

      {:error, exception} ->
        {:error, {:unreachable, Exception.message(exception)}}
    end
  end

  defp retry_after(response) do
    with [value | _] <- Req.Response.get_header(response, "retry-after"),
         {seconds, ""} when seconds > 0 <- Integer.parse(value) do
      seconds
    else
      _ -> nil
    end
  end
end
