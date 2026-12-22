defmodule Busybody.Sources.TaxiiTest do
  use Busybody.DataCase, async: false

  import Busybody.SourcesFixtures

  alias Busybody.Intel.{Observable, SourceReport}
  alias Busybody.Sources
  alias Busybody.Sources.Connectors.Taxii
  alias Busybody.Sources.{HTTP, Source, SourceObject}

  @now ~U[2026-12-22 12:00:00.000000Z]
  @amber Stix.V21.MarkingDefinition.tlp("2.0", "amber").id
  @objects "/api1/collections/c1/objects/"

  defp taxii(config \\ %{}, secrets \\ nil) do
    config = Map.merge(%{"url" => "https://taxii.example/api1/", "collection_id" => "c1"}, config)
    source_fixture(%{connector: "taxii", config: config, secrets: secrets})
  end

  defp object(type, id, properties) do
    Map.merge(
      %{
        "type" => type,
        "spec_version" => "2.1",
        "id" => "#{type}--#{id}",
        "created" => "2026-12-01T00:00:00.000Z",
        "modified" => "2026-12-10T00:00:00.000Z"
      },
      properties
    )
  end

  defp indicator(id, pattern, properties \\ %{}) do
    object(
      "indicator",
      id,
      Map.merge(
        %{"pattern" => pattern, "pattern_type" => "stix", "valid_from" => "2026-12-01T00:00:00Z"},
        properties
      )
    )
  end

  defp sco(type, id, properties),
    do:
      properties
      |> Map.merge(%{"type" => type, "spec_version" => "2.1", "id" => "#{type}--#{id}"})

  defp page(objects, headers \\ %{}, more \\ false, next \\ nil) do
    envelope = %{"objects" => objects, "more" => more}
    envelope = if next, do: Map.put(envelope, "next", next), else: envelope
    {envelope, headers}
  end

  # Serves `pages` in turn, then fails, and sends the test the query of each request.
  defp serve(pages) do
    test = self()
    {:ok, agent} = Agent.start_link(fn -> pages end)

    Req.Test.stub(HTTP, &next_page(&1, test, agent))
  end

  defp next_page(conn, test, agent) do
    conn = Plug.Conn.fetch_query_params(conn)
    send(test, {:request, conn.request_path, conn.query_params})

    case Agent.get_and_update(agent, &Enum.split(&1, 1)) do
      [{envelope, headers}] -> respond(conn, envelope, headers)
      [] -> Plug.Conn.send_resp(conn, 500, "")
    end
  end

  defp respond(conn, envelope, headers) do
    headers
    |> Enum.reduce(conn, fn {name, value}, conn ->
      Plug.Conn.put_resp_header(conn, name, value)
    end)
    |> Plug.Conn.put_resp_content_type("application/taxii+json;version=2.1", nil)
    |> Plug.Conn.send_resp(200, JSON.encode!(envelope))
  end

  @first "2026-12-22T10:00:00.000001Z"
  @last "2026-12-22T11:00:00.123456Z"

  @tag :capture_log
  test "maps indicators and observables, and keeps what it cannot map" do
    serve([
      page(
        [
          indicator(
            "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a01",
            "[ipv4-addr:value = '93.184.216.34' OR domain-name:value = 'evil.com']",
            %{
              "confidence" => 85,
              "labels" => ["c2"],
              "description" => "A C2 server",
              "valid_until" => "2027-01-01T00:00:00Z",
              "object_marking_refs" => [@amber]
            }
          ),
          indicator("6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a02", "[file:size > 10]"),
          sco("ipv4-addr", "0b0c3e2a-3c5e-5b8d-9a7c-5d7c3c1a2b01", %{"value" => "93.184.216.35"})
        ],
        %{"x-taxii-date-added-first" => @first, "x-taxii-date-added-last" => @first},
        true,
        "p2"
      ),
      page(
        [
          sco("file", "0b0c3e2a-3c5e-5b8d-9a7c-5d7c3c1a2b02", %{
            "hashes" => %{
              "MD5" => String.duplicate("a", 32),
              "SHA-256" => String.duplicate("b", 64)
            }
          }),
          object("malware", "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a03", %{
            "name" => "x",
            "is_family" => false
          }),
          # No pattern: stix rejects it.
          object("indicator", "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a04", %{
            "pattern_type" => "stix",
            "valid_from" => "2026-12-01T00:00:00Z"
          })
        ],
        %{"x-taxii-date-added-first" => @last, "x-taxii-date-added-last" => @last}
      )
    ])

    source = taxii()

    assert %{
             status: :ok,
             new: 5,
             skipped: 2,
             rejected: 1,
             rejections: rejections,
             by_type: by_type
           } =
             Sources.fetch(source, @now)

    assert rejections == %{"that stix rejects: pattern: is required" => 1}

    assert by_type == %{
             "indicator" => %{"skipped" => 1, "rejected" => 1},
             "malware" => %{"skipped" => 1}
           }

    assert_received {:request, @objects, %{"limit" => "1000"} = first}
    refute Map.has_key?(first, "added_after")

    report =
      Repo.get_by!(SourceReport,
        observable_id: Repo.get_by!(Observable, value: "93.184.216.34").id
      )

    assert %{confidence: 85, tlp: :amber, labels: ["c2"], description: "A C2 server"} = report
    assert report.expires_at == ~U[2027-01-01 00:00:00.000000Z]
    assert report.first_seen == ~U[2026-12-01 00:00:00.000000Z]
    assert report.raw["id"] == "indicator--6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a01"

    assert Repo.get_by!(Observable, type: :domain, value: "evil.com")

    assert %{confidence: 80} =
             Repo.get_by!(SourceReport,
               observable_id: Repo.get_by!(Observable, value: "93.184.216.35").id
             )

    assert ["indicator", "malware"] =
             SourceObject |> Repo.all() |> Enum.map(& &1.type) |> Enum.sort()

    assert Repo.aggregate("observable_links", :count) == 2

    assert %{"added_after" => "2026-12-22T11:00:00.123455Z", "no_next" => false} =
             Repo.get!(Source, source.id).cursor
  end

  test "partial values, the later date, no future, and revocation" do
    serve([
      page([
        indicator(
          "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a11",
          "[domain-name:value = 'partial.example'] AND [file:name = 'a.exe']",
          %{"valid_from" => "2026-12-15T00:00:00Z"}
        ),
        indicator(
          "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a12",
          "[url:value = 'http://later.example/']",
          %{"valid_from" => "2030-01-01T00:00:00Z", "modified" => "2030-01-02T00:00:00.000Z"}
        ),
        indicator(
          "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a13",
          "[ipv4-addr:value = '93.184.216.36']",
          %{"revoked" => true}
        )
      ])
    ])

    assert %{status: :ok, new: 3} = Sources.fetch(taxii(), @now)
    report = &Repo.get_by!(SourceReport, observable_id: Repo.get_by!(Observable, value: &1).id)

    # valid_from is later than modified.
    assert %{partial: true, last_seen: ~U[2026-12-15 00:00:00.000000Z]} =
             report.("partial.example")

    assert %{partial: false, first_seen: @now, last_seen: @now} =
             report.("http://later.example/")

    assert %{expires_at: @now} = report.("93.184.216.36")
  end

  test "resumes from the saved cursor as it is" do
    serve([page([])])
    source = taxii()
    Repo.update_all(Source, set: [cursor: %{"added_after" => "2026-12-22T11:00:00.123455Z"}])

    assert %{status: :ok} = Sources.fetch(Repo.get!(Source, source.id), @now)
    assert_received {:request, @objects, %{"added_after" => "2026-12-22T11:00:00.123455Z"}}
    assert %{"added_after" => "2026-12-22T11:00:00.123455Z"} = Repo.get!(Source, source.id).cursor
  end

  test "notes a server that has more pages but no next" do
    serve([
      page([], %{"x-taxii-date-added-last" => @first}, true),
      page([], %{"x-taxii-date-added-last" => @last})
    ])

    source = taxii()
    assert %{status: :ok} = Sources.fetch(source, @now)
    assert Taxii.no_next?(Repo.get!(Source, source.id).cursor)
  end

  test "saves each page with its cursor, so a failed stream resumes after the last one" do
    sco = sco("ipv4-addr", "0b0c3e2a-3c5e-5b8d-9a7c-5d7c3c1a2b03", %{"value" => "93.184.216.37"})
    serve([page([sco], %{"x-taxii-date-added-last" => @first}, true, "p2")])
    source = taxii()

    assert %{status: :failed, error: %{"reason" => "taxii"}} = Sources.fetch(source, @now)
    assert Repo.get_by!(Observable, value: "93.184.216.37")

    assert %{"added_after" => "2026-12-22T10:00:00.000000Z"} =
             Repo.get!(Source, source.id).cursor
  end

  test "waits as long as the server asks" do
    Req.Test.stub(HTTP, fn conn ->
      conn |> Plug.Conn.put_resp_header("retry-after", "120") |> Plug.Conn.send_resp(429, "")
    end)

    assert %{status: :rate_limited, retry_at: retry_at} = Sources.fetch(taxii(), @now)
    assert_in_delta DateTime.diff(retry_at, DateTime.utc_now()), 120, 2
  end

  test "sends its credentials, and needs them" do
    test = self()

    Req.Test.stub(HTTP, fn conn ->
      send(test, {:auth, Plug.Conn.get_req_header(conn, "authorization")})
      {envelope, _} = page([])

      conn
      |> Plug.Conn.put_resp_content_type("application/taxii+json;version=2.1", nil)
      |> Plug.Conn.send_resp(200, JSON.encode!(envelope))
    end)

    assert %{status: :ok} = Sources.fetch(taxii(%{"auth" => "bearer"}, %{"secret" => "t"}), @now)
    assert_received {:auth, ["Bearer t"]}

    assert %{status: :failed, error: %{"reason" => "missing_key"}} =
             Sources.fetch(taxii(%{"auth" => "bearer"}), @now)
  end

  test "needs a collection" do
    source =
      source_fixture(%{connector: "taxii", config: %{"url" => "https://taxii.example/api1/"}})

    assert %{error: %{"reason" => "taxii", "detail" => "no collection id is set"}} =
             Sources.fetch(source, @now)
  end

  test "reaches only the internet" do
    Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)

    for url <- ["https://10.0.0.1/api1/", "https://metadata.example/taxii2/"] do
      assert %{error: %{"reason" => "internal_address"}} =
               Sources.fetch(taxii(%{"url" => url}), @now)
    end
  end

  test "finds the default API root, and lists collections" do
    test = self()

    Req.Test.stub(HTTP, fn conn ->
      send(test, {:request, conn.request_path})

      body =
        case conn.request_path do
          "/taxii2/" ->
            %{"title" => "t", "default" => "https://taxii.example/api2/"}

          "/api2/collections/" ->
            %{
              "collections" => [
                %{"id" => "c1", "title" => "One", "can_read" => true, "can_write" => false}
              ]
            }
        end

      conn
      |> Plug.Conn.put_resp_content_type("application/taxii+json;version=2.1", nil)
      |> Plug.Conn.send_resp(200, JSON.encode!(body))
    end)

    assert {:ok, [%{id: "c1", title: "One"}]} =
             Taxii.collections(taxii(%{"url" => "https://taxii.example/taxii2/"}))

    assert_received {:request, "/taxii2/"}
    assert_received {:request, "/api2/collections/"}
  end
end
