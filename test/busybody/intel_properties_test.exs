defmodule Busybody.IntelPropertiesTest do
  # Not async: like the Intel tests, runs store addresses that other tests store too.
  use Busybody.DataCase, async: false
  use ExUnitProperties

  import Busybody.Generators
  import Busybody.SourcesFixtures

  alias Busybody.Intel
  alias Busybody.Intel.{Normalise, Observable}

  @moduletag :property_db

  @now ~U[2026-12-20 12:00:00.000000Z]

  defp entry(type, value, attrs \\ %{}),
    do: Map.merge(%{type: type, value: value, raw: %{}}, attrs)

  describe "CIDR bounds" do
    property "a source takes networks of its bound or smaller, and counts the others as rejected" do
      check all bound <- integer(12..32),
                networks <-
                  list_of(one_of([observable(:ipv4_cidr), observable(:ipv6_cidr)]),
                    max_length: 30
                  ),
                max_runs: runs(:db) do
        rolled_back(fn ->
          source = source_fixture(%{min_ipv4_prefix: bound, accepted_tags: Normalise.tags()})
          entries = Enum.map(networks, fn {type, raw} -> entry(type, raw) end)

          too_large =
            Enum.count(networks, fn {type, raw} ->
              {:ok, type, value, _tags} = Normalise.normalise(type, raw)
              prefix(value) < if(type == :ipv4_cidr, do: bound, else: 32)
            end)

          assert %{rejected: ^too_large} = Intel.ingest(source, entries, @now)

          for %{type: type, value: value} <- Repo.all(Observable) do
            assert prefix(value) >= if(type == :ipv4_cidr, do: bound, else: 32)
          end
        end)
      end
    end

    property "no source can take IPv4 networks larger than /12" do
      check all bound <- integer(0..11), max_runs: runs(:db) do
        rolled_back(fn ->
          assert_raise Ecto.ConstraintError, fn -> source_fixture(%{min_ipv4_prefix: bound}) end
        end)
      end
    end
  end

  # Found by "no source can take IPv4 networks larger than /12".
  test "a source cannot be set to take a /11" do
    assert_raise Ecto.ConstraintError, fn -> source_fixture(%{min_ipv4_prefix: 11}) end
  end

  defp prefix(value), do: value |> String.split("/") |> List.last() |> String.to_integer()
end
