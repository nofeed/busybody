defmodule Busybody.Sources.HTTP do
  @moduledoc """
  HTTP requests to feeds, with failures as `t:Busybody.Sources.Connector.reason/0`.

  Sources can only reach the internet. Otherwise whoever controls a source, or its DNS, could make
  this server read its own network or the metadata service of its cloud. The name is looked up once,
  and the request goes to the address that was checked, so a later DNS answer changes nothing.
  Redirects are not followed, for the same reason and because they could take an API key along.
  """

  alias Busybody.Intel.Normalise
  alias Busybody.Sources.{Connector, TooLargeError}

  @max_bytes 50_000_000

  @doc """
  Makes a request and returns the body as it arrives. Reading it raises
  `Busybody.Sources.TooLargeError` when it does not end in time.

  Nothing is retried here: the scheduler decides when to try again.
  """
  @spec request(keyword()) :: {:ok, Enumerable.t(binary())} | {:error, Connector.reason()}
  def request(options) do
    {url, options} = Keyword.pop!(options, :url)

    with {:ok, url, host} <- resolve(URI.parse(url)) do
      [retry: false, redirect: false, receive_timeout: 60_000, user_agent: "busybody"]
      |> Keyword.merge(Application.get_env(:busybody, :req_options, []))
      |> Keyword.merge(url: url, connect_options: [hostname: host], into: :self)
      |> Req.new()
      |> Req.request(options)
      |> result()
    end
  end

  defp resolve(%URI{scheme: "https", host: host} = url) when host not in [nil, ""] do
    with {:ok, type, address} <- lookup(String.to_charlist(host)),
         {:ok, _type, _address, []} <- Normalise.normalise(type, address) do
      {:ok, %{url | host: address}, host}
    else
      {:ok, _type, _address, _tags} -> {:error, :internal_address}
      {:error, reason} -> {:error, {:unreachable, List.to_string(:inet.format_error(reason))}}
    end
  end

  defp resolve(%URI{}), do: {:error, :not_https}

  defp lookup(host) do
    with {:error, _no_ipv4} <- lookup(host, :inet, :ipv4), do: lookup(host, :inet6, :ipv6)
  end

  defp lookup(host, family, type) do
    with {:ok, address} <- :inet.getaddr(host, family),
         do: {:ok, type, address |> :inet.ntoa() |> List.to_string()}
  end

  defp result({:ok, %Req.Response{status: 200} = response}), do: {:ok, limit(response.body)}

  defp result({:ok, %Req.Response{status: status} = response}) do
    :ok = Req.cancel_async_response(response)

    if status == 429,
      do: {:error, {:rate_limited, retry_after(response)}},
      else: {:error, {:http_status, status}}
  end

  defp result({:error, exception}), do: {:error, {:unreachable, Exception.message(exception)}}

  defp limit(chunks) do
    Stream.transform(chunks, 0, fn chunk, size ->
      size = size + byte_size(chunk)
      if size > @max_bytes, do: raise(TooLargeError)
      {[chunk], size}
    end)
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
