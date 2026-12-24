defmodule Busybody.Sources.MedallionTest do
  @moduledoc """
  The TAXII connector against medallion, the reference server of OASIS, behind TLS.
  `check-medallion` starts it (`test/medallion`) and runs these.
  """

  use Busybody.DataCase, async: false
  use Mimic

  import Busybody.SourcesFixtures

  alias Busybody.Intel.Observable
  alias Busybody.Sources
  alias Busybody.Sources.Connectors.Taxii

  @moduletag :medallion

  @now ~U[2026-12-24 12:00:00.000000Z]
  @url "https://localhost:8443/taxii2/"
  @collection "91a7b528-80eb-42ed-a74d-c6fbd5a26116"

  defp medallion(password \\ "taxi") do
    source_fixture(%{
      connector: "taxii",
      config: %{
        "url" => @url,
        "collection_id" => @collection,
        "auth" => "basic",
        "username" => "busybody"
      },
      secrets: %{"secret" => password}
    })
  end

  defp trust_ca,
    do: connect(connect_options: [transport_opts: [cacertfile: "_build/medallion-ca.crt"]])

  test "a connection test finds the API root and its collections" do
    trust_ca()
    allow_loopback()

    assert {:ok, %{api_root: "https://localhost:8443/api1/", collections: collections}} =
             Taxii.test_connection(medallion())

    assert [{"Example bundles", true}, {"Secret", false}] =
             collections |> Enum.map(&{&1.title, &1.can_read}) |> Enum.sort()
  end

  test "a fetch reads every page, and the next one starts at its cursor" do
    trust_ca()
    allow_loopback()
    source = medallion()

    # The 231 objects of the bundles come in three pages. 30 indicators have values busybody knows;
    # four of those are networks larger than /16, and one is a domain with a space in it.
    assert %{status: :ok, new: 45, rejected: 5, skipped: 201, by_type: by_type} =
             Sources.fetch(source, @now)

    assert by_type["indicator"] == %{"skipped" => 7}
    assert Repo.get_by!(Observable, value: "hugesoft.org").type == :domain

    # Only the last object, which was added at the instant of the cursor, comes again.
    source = Sources.get(source.id)
    assert %{"added_after" => "2026-01-01T00:00:00.229999Z"} = source.cursor
    assert %{status: :ok, new: 0, rejected: 0, skipped: 1} = Sources.fetch(source, @now)
  end

  test "wrong credentials are refused" do
    trust_ca()
    allow_loopback()

    assert Taxii.test_connection(medallion("wrong")) ==
             {:error, {:taxii, "the server refused the credentials (401)"}}
  end

  test "a certificate of a CA that is not trusted is refused" do
    connect()
    allow_loopback()
    assert {:error, {:taxii, message}} = Taxii.test_connection(medallion())
    assert message =~ "Unknown CA"
  end

  test "its loopback address is refused, as in production" do
    trust_ca()
    assert Taxii.test_connection(medallion()) == {:error, :internal_address}
  end
end
