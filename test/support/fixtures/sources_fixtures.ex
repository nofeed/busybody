defmodule Busybody.SourcesFixtures do
  @moduledoc "Sources to use in tests."

  alias Busybody.Repo
  alias Busybody.Sources.Source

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

  @doc "Answers each path of a TAXII server with its body, or 404, and sends the test each path."
  def serve_paths(replies) do
    test = self()

    Req.Test.stub(Busybody.Sources.HTTP, fn conn ->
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
