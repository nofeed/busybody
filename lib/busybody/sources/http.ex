defmodule Busybody.Sources.HTTP do
  @moduledoc """
  HTTP requests to feeds, with failures as `t:Busybody.Sources.Connector.reason/0`.

  Sources can only reach the internet. Otherwise whoever controls a source, or its DNS, could make
  this server read its own network or the metadata service of its cloud. The name is looked up once,
  and the request goes to the address that was checked, so a later DNS answer changes nothing.
  Redirects are not followed, for the same reason and because they could take an API key along.

  Nothing is unpacked: a request asks for a plain reply, and a compressed one is refused.
  """

  alias Busybody.Intel.Normalise
  alias Busybody.Sources.{Connector, RefusedError, TooLargeError}

  @max_bytes 50_000_000

  @doc """
  Makes a request and returns the body as it arrives. Reading it raises
  `Busybody.Sources.TooLargeError` when it does not end in time.

  Nothing is retried here: the scheduler decides when to try again. Besides the options of
  `Req.new/1` it takes `:schemes`, by default only `"https"`.
  """
  @spec request(keyword()) :: {:ok, Enumerable.t(binary())} | {:error, Connector.reason()}
  def request(options) do
    {schemes, options} = Keyword.pop(options, :schemes, ["https"])

    [retry: false, redirect: false, receive_timeout: 60_000, user_agent: "busybody"]
    |> Keyword.merge(req_options())
    |> Keyword.merge(options)
    |> Keyword.put(:into, :self)
    |> Req.new()
    |> Req.Request.put_header("accept-encoding", "identity")
    |> attach(schemes)
    |> Req.request()
    |> result()
  end

  @doc "Options for `Req.new/1` that every request of busybody takes, such as the test stub."
  @spec req_options() :: keyword()
  def req_options, do: Application.get_env(:busybody, :req_options, [])

  @doc """
  A `Req` plugin: each request goes over HTTPS to a public address, which is looked up once and
  then used for the connection. A request that cannot is not sent, and fails with
  `Busybody.Sources.RefusedError`.
  """
  @spec attach(Req.Request.t()) :: Req.Request.t()
  def attach(%Req.Request{} = request), do: attach(request, ["https"])

  defp attach(request, schemes),
    do: Req.Request.append_request_steps(request, busybody_pin: &pin(&1, schemes))

  defp pin(%Req.Request{url: url} = request, schemes) do
    case resolve(url, schemes) do
      {:ok, address, host} ->
        connect = request.options |> Map.get(:connect_options, []) |> Keyword.put(:hostname, host)

        Req.Request.put_option(
          %{request | url: %{url | host: address}},
          :connect_options,
          connect
        )

      {:error, reason} ->
        {request, RefusedError.exception(reason: reason)}
    end
  end

  defp resolve(%URI{scheme: scheme, host: host}, schemes) when host not in [nil, ""] do
    with true <- scheme in schemes,
         {:ok, type, address} <- lookup(String.to_charlist(host)),
         {:ok, _type, _address, []} <- Normalise.normalise(type, address) do
      {:ok, address, host}
    else
      false -> {:error, :not_https}
      {:ok, _type, _address, _tags} -> {:error, :internal_address}
      # Only link-local addresses have a zone (`fe80::1%01`), which defang does not read.
      {:error, :invalid} -> {:error, :internal_address}
      {:error, reason} -> {:error, {:unreachable, List.to_string(:inet.format_error(reason))}}
    end
  end

  defp resolve(%URI{}, _schemes), do: {:error, :not_https}

  defp lookup(host) do
    with {:error, _no_ipv4} <- lookup(host, :inet, :ipv4), do: lookup(host, :inet6, :ipv6)
  end

  defp lookup(host, family, type) do
    with {:ok, address} <- :inet.getaddr(host, family),
         do: {:ok, type, address |> :inet.ntoa() |> List.to_string()}
  end

  defp result({:ok, %Req.Response{status: 200} = response}) do
    if response
       |> Req.Response.get_header("content-encoding")
       |> Enum.all?(&(String.downcase(&1) == "identity")) do
      {:ok, limit(response.body)}
    else
      :ok = Req.cancel_async_response(response)
      {:error, :compressed_reply}
    end
  end

  defp result({:ok, %Req.Response{status: status} = response}) do
    :ok = Req.cancel_async_response(response)

    if status in [429, 503],
      do: {:error, {:rate_limited, retry_after(response)}},
      else: {:error, {:http_status, status}}
  end

  defp result({:error, %RefusedError{reason: reason}}), do: {:error, reason}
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
