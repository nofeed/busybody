defmodule Busybody.Sources.TaxiiTest do
  use Busybody.DataCase, async: false

  import Busybody.SourcesFixtures

  alias Busybody.Intel.{Observable, SourceReport}
  alias Busybody.Sources
  alias Busybody.Sources.Connectors.Taxii
  alias Busybody.Sources.{HTTP, Source, SourceObject}

  @now ~U[2026-12-22 12:00:00.000000Z]
  @amber Stix.V21.MarkingDefinition.tlp("2.0", "amber").id
  @url "https://taxii.example/api1/"
  @objects "/api1/collections/c1/objects/"

  defp taxii(config \\ %{}, secrets \\ nil) do
    config =
      Map.merge(
        %{
          "url" => "https://taxii.example/api1/",
          "api_root" => "https://taxii.example/api1/",
          "collection_id" => "c1"
        },
        config
      )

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
  test "stores networks from patterns, unless they are too large" do
    serve([
      page([
        indicator(
          "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0b01",
          "[ipv4-addr:value ISSUBSET '45.9.148.0/24' OR ipv6-addr:value ISSUBSET '2a00:1450::/32']"
        ),
        indicator(
          "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0b02",
          "[ipv4-addr:value ISSUBSET '45.0.0.0/8']"
        )
      ])
    ])

    assert %{status: :ok, new: 2, rejected: 1, skipped: 0} = Sources.fetch(taxii(), @now)

    assert Repo.all(from o in Observable, order_by: o.type, select: {o.type, o.value}) ==
             [{:ipv4_cidr, "45.9.148.0/24"}, {:ipv6_cidr, "2a00:1450::/32"}]
  end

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
             Repo.all(from o in SourceObject, where: not is_nil(o.reason), select: o.type)
             |> Enum.sort()

    assert Repo.aggregate("observable_links", :count) == 2

    assert %{"added_after" => "2026-12-22T11:00:00.123455Z"} = Repo.get!(Source, source.id).cursor
  end

  test "an object is stored once, however many values it names" do
    size = fn count ->
      Repo.delete_all(Source)
      values = for n <- 1..count, do: "ipv4-addr:value = '45.1.#{div(n, 250)}.#{rem(n, 250)}'"
      pattern = "[" <> Enum.join(values, " OR ") <> "]"
      serve([page([indicator("6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a21", pattern)])])
      assert %{status: :ok, new: ^count} = Sources.fetch(taxii(), @now)

      assert [%{reason: nil, raw: %{"pattern" => ^pattern, "id" => id}}] = Repo.all(SourceObject)
      raws = Repo.all(from r in SourceReport, select: r.raw, distinct: true)
      assert [%{"id" => ^id, "sha256" => _digest}] = raws

      Repo.one(from r in SourceReport, select: sum(fragment("pg_column_size(?)", r.raw)))
    end

    small = size.(200)
    Repo.delete_all(Observable)
    assert size.(2_000) == 10 * small
  end

  test "a change of an object counts for every value it names, and the same object for none" do
    source = taxii()
    pattern = "[ipv4-addr:value = '93.184.216.34' OR domain-name:value = 'evil.com']"
    object = indicator("6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a22", pattern, %{"x_note" => "a"})

    fetch = fn object ->
      serve([page([object])])
      Sources.fetch(source, @now)
    end

    assert %{new: 2} = fetch.(object)
    assert %{unchanged: 2} = fetch.(object)
    assert %{updated: 2} = fetch.(%{object | "x_note" => "b"})
    assert [%{raw: %{"x_note" => "b"}}] = Repo.all(SourceObject)
  end

  test "an object that PostgreSQL can't store is rejected with its values, and the others stay" do
    serve([
      page([
        object("malware", "6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a23", %{
          "name" => "a" <> <<0>>,
          "is_family" => false
        }),
        indicator("6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a24", "[domain-name:value = 'evil.com']", %{
          "x_note" => <<0>>
        }),
        indicator("6bd7a6c4-e9a6-4bd7-8a3b-1b3c2f2d0a25", "[ipv4-addr:value = '93.184.216.34']")
      ])
    ])

    assert %{status: :ok, new: 1, skipped: 0, rejections: %{"with a NUL character" => 2}} =
             Sources.fetch(taxii(), @now)

    assert [%{value: "93.184.216.34"}] = Repo.all(Observable)
    assert [%{type: "indicator"}] = Repo.all(SourceObject)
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

  test "a fetch whose feed changes stops after the batch, and leaves the cursor cleared" do
    test = self()

    first =
      sco("ipv4-addr", "0b0c3e2a-3c5e-5b8d-9a7c-5d7c3c1a2b04", %{"value" => "93.184.216.38"})

    second =
      sco("ipv4-addr", "0b0c3e2a-3c5e-5b8d-9a7c-5d7c3c1a2b05", %{"value" => "93.184.216.39"})

    {:ok, agent} = Agent.start_link(fn -> 0 end)

    # The first page is stored with its cursor; the second waits until the test lets it go.
    Req.Test.stub(HTTP, fn conn ->
      case Agent.get_and_update(agent, &{&1, &1 + 1}) do
        0 ->
          respond(conn, %{"objects" => [first], "more" => true}, %{
            "x-taxii-date-added-last" => @first
          })

        1 ->
          send(test, {:blocked, self()})
          assert_receive :go, 1_000

          respond(conn, %{"objects" => [second], "more" => true}, %{
            "x-taxii-date-added-last" => @last
          })
      end
    end)

    source = taxii()
    fetch = Task.async(fn -> Sources.fetch(source, @now) end)
    assert_receive {:blocked, fetching}, 1_000
    assert %{"added_after" => _first} = Repo.get!(Source, source.id).cursor

    Repo.get!(Source, source.id)
    |> then(&Source.config_changeset(&1, %{&1.config | "collection_id" => "c2"}))
    |> Repo.update!()

    send(fetching, :go)
    assert %{status: :ok} = Task.await(fetch)
    assert Repo.get!(Source, source.id).cursor == nil
    assert Repo.get_by(Observable, value: "93.184.216.39")
  end

  test "a new feed cannot be saved over another made since the source was read" do
    source = taxii()

    source
    |> Source.config_changeset(%{source.config | "collection_id" => "c2"})
    |> Repo.update!()

    assert_raise Ecto.StaleEntryError, fn ->
      source
      |> Source.config_changeset(%{source.config | "collection_id" => "c3"})
      |> Repo.update!()
    end
  end

  test "resumes from the saved cursor as it is" do
    serve([page([])])
    source = taxii()
    Repo.update_all(Source, set: [cursor: %{"added_after" => "2026-12-22T11:00:00.123455Z"}])

    assert %{status: :ok} = Sources.fetch(Repo.get!(Source, source.id), @now)
    assert_received {:request, @objects, %{"added_after" => "2026-12-22T11:00:00.123455Z"}}
    assert %{"added_after" => "2026-12-22T11:00:00.123455Z"} = Repo.get!(Source, source.id).cursor
  end

  test "passes a saved cursor with an offset to deniro as it is" do
    serve([page([])])
    source = taxii()
    Repo.update_all(Source, set: [cursor: %{"added_after" => "2026-12-22T12:00:00+01:00"}])

    assert %{status: :ok} = Sources.fetch(Repo.get!(Source, source.id), @now)
    assert_received {:request, @objects, %{"added_after" => _added_after}}
  end

  test "a stored API root with a URL that is not HTTPS fails the run" do
    Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)

    assert %{status: :failed, error: %{"reason" => "taxii"}} =
             Sources.fetch(taxii(%{"url" => "http://plain.example/"}), @now)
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
               Sources.fetch(taxii(%{"url" => url, "api_root" => nil}), @now)
    end
  end

  @api_root %{
    "title" => "One",
    "versions" => ["application/taxii+json;version=2.1"],
    "max_content_length" => 1_000
  }
  @collections %{
    "collections" => [%{"id" => "c1", "title" => "One", "can_read" => true, "can_write" => false}]
  }

  defp test_connection(url), do: Taxii.test_connection(taxii(%{"url" => url, "api_root" => nil}))

  test "opens a discovery URL, a bare host or an API root, and lists its collections" do
    serve_paths(%{
      "/taxii2/" => %{"title" => "t", "default" => "/api1/"},
      "/api1/" => @api_root,
      "/api1/collections/" => @collections
    })

    for url <- ["https://taxii.example/taxii2/", "https://taxii.example"] do
      assert {:ok, %{api_root: "https://taxii.example/api1/", collections: [%{id: "c1"}]}} =
               test_connection(url)

      assert_received {:request, "/taxii2/"}
      assert_received {:request, "/api1/"}
      assert_received {:request, "/api1/collections/"}
      refute_received {:request, _path}
    end

    assert {:ok, %{api_root: "https://taxii.example/api1/"}} =
             test_connection("https://taxii.example/api1/")

    assert_received {:request, "/api1/"}
    assert_received {:request, "/api1/collections/"}
    refute_received {:request, _path}
  end

  test "a fetch with a stored API root asks only for objects; one without opens the URL first" do
    serve([page([])])
    assert %{status: :ok} = Sources.fetch(taxii(%{"page_limit" => 50}), @now)
    assert_received {:request, @objects, %{"limit" => "50"}}
    refute_received {:request, _path, _query}

    serve_paths(%{"/api1/" => @api_root, @objects => %{"objects" => [], "more" => false}})
    assert %{status: :ok} = Sources.fetch(taxii(%{"api_root" => nil}), @now)
    assert_received {:request, "/api1/"}
    assert_received {:request, @objects}
  end

  test "a new URL drops the API root and the cursor; the page limit is a whole number in range" do
    source =
      taxii() |> Ecto.Changeset.change(cursor: %{"added_after" => @first}) |> Repo.update!()

    moved = Source.config_changeset(source, %{source.config | "url" => "https://b.example/api1/"})
    refute Map.has_key?(Ecto.Changeset.get_field(moved, :config), "api_root")
    assert Ecto.Changeset.get_field(moved, :cursor) == nil

    same = Source.config_changeset(source, Map.put(source.config, "page_limit", "500"))
    assert %{"api_root" => _root, "page_limit" => 500} = Ecto.Changeset.get_field(same, :config)
    assert Ecto.Changeset.get_field(same, :cursor) == %{"added_after" => @first}

    for limit <- [0, 5_001, "abc", "1.5"] do
      refute Source.config_changeset(source, Map.put(source.config, "page_limit", limit)).valid?
    end
  end

  test "says why a connection test failed" do
    serve_paths(%{"/taxii2/" => %{"title" => "t", "api_roots" => ["/a/", "https://b.example/"]}})

    assert {:error, {:choose_api_root, ["https://taxii.example/a/", "https://b.example/"]}} =
             test_connection("https://taxii.example/taxii2/")

    serve_paths(%{"/taxii2/" => %{"title" => "t", "default" => "https://b.example/api1/"}})

    assert {:error, {:api_root_elsewhere, "https://b.example/api1/"}} =
             test_connection("https://taxii.example/taxii2/")

    refute_received {:request, "/api1/"}

    serve_paths(%{
      "/api1/" => %{@api_root | "versions" => ["application/taxii+json;version=2.0"]}
    })

    assert {:error, {:taxii, "this server speaks " <> _versions}} = test_connection(@url)

    serve_paths(%{"/api1/" => %{"something" => "else"}})

    assert {:error, {:taxii, "this URL isn't a TAXII 2.1 server" <> _hint}} =
             test_connection(@url)

    Req.Test.stub(HTTP, &Plug.Conn.send_resp(&1, 401, ""))

    assert {:error, {:taxii, "the server refused the credentials (401)"}} =
             test_connection(@url)
  end

  test "opens only URLs on the internet" do
    Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)
    assert {:error, :internal_address} = test_connection("https://metadata.example/api1/")
    assert {:error, {:taxii, _https_only}} = test_connection("http://taxii.example/api1/")
  end

  test "asks for a larger page when more objects share one date than fit in one" do
    serve([page([], %{"x-taxii-date-added-last" => @first}, true)])
    source = taxii()
    Repo.update_all(Source, set: [cursor: %{"added_after" => @first}])

    assert %{error: %{"detail" => "more objects share one added date" <> _rest}} =
             Sources.fetch(Repo.get!(Source, source.id), @now)
  end
end
