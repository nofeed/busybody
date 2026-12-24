defmodule Busybody.SourcesFixtures do
  @moduledoc "Sources to use in tests."

  alias Busybody.Intel.Normalise
  alias Busybody.Repo
  alias Busybody.Sources.{HTTP, Source}

  def source_fixture(attrs \\ %{}) do
    %Source{
      name: "Source #{System.unique_integer([:positive])}",
      connector: "generic_list",
      interval_minutes: 60,
      confidence: 80
    }
    |> Map.merge(attrs)
    |> Repo.insert!()
  end

  @doc "Lets the requests of this test connect, with these options. Not for async tests."
  def connect(options \\ []) do
    stubbed = HTTP.req_options()
    Application.put_env(:busybody, :req_options, options)
    ExUnit.Callbacks.on_exit(fn -> Application.put_env(:busybody, :req_options, stubbed) end)
  end

  @doc """
  Gives `127.0.0.1` the verdict of a public address in this test, to reach a server of its own. The
  lookup, the pinning and the connection stay real.
  """
  def allow_loopback do
    Mimic.stub(Normalise, :normalise, fn
      :ipv4, "127.0.0.1" -> {:ok, :ipv4, "127.0.0.1", []}
      type, value -> Mimic.call_original(Normalise, :normalise, [type, value])
    end)
  end

  @doc "Answers each path of a TAXII server with its body, or 404, and sends the test each path."
  def serve_paths(replies) do
    test = self()

    Req.Test.stub(HTTP, fn conn ->
      send(test, {:request, conn.request_path})

      case Map.fetch(replies, conn.request_path) do
        {:ok, body} ->
          conn
          |> Plug.Conn.put_resp_content_type("application/taxii+json;version=2.1", nil)
          |> Plug.Conn.send_resp(200, JSON.encode!(body))

        :error ->
          Plug.Conn.send_resp(conn, 404, "")
      end
    end)
  end
end
