defmodule Busybody.SourcesPropertiesTest do
  # Not async: like the Intel properties, runs store values that other tests store too.
  use Busybody.DataCase, async: false
  use ExUnitProperties

  import Busybody.Generators
  import Busybody.SourcesFixtures

  alias Busybody.Intel
  alias Busybody.Intel.{Observable, SourceReport}
  alias Busybody.Sources.Source

  @moduletag :property_db

  @now ~U[2026-12-20 12:00:00.000000Z]

  defmodule BrokenError do
    defexception message: "the feed broke"
  end

  describe "cursors and crashes" do
    property "a broken feed leaves the last committed cursor, and what came before it" do
      check all items <- feed(),
                at <- integer(0..length(items)),
                max_runs: runs(:db) do
        committed = committed(items, at)

        rolled_back(fn ->
          source = source_fixture()
          assert_raise BrokenError, fn -> Intel.ingest(source, broken(items, at), @now) end

          # The cursor is the last one whose batch was stored, and never past a lost record.
          assert Repo.get!(Source, source.id).cursor == last_cursor(committed)
          assert stored_values() == values(committed)
        end)
      end
    end

    property "fetching again from the stored cursor gives what one whole fetch gives" do
      check all items <- feed(),
                at <- integer(0..length(items)),
                max_runs: runs(:db) do
        whole =
          rolled_back(fn ->
            Intel.ingest(source_fixture(), items, @now)
            snapshot()
          end)

        resumed =
          rolled_back(fn ->
            source = source_fixture()
            assert_raise BrokenError, fn -> Intel.ingest(source, broken(items, at), @now) end

            # A connector continues after its cursor. Records that come again change nothing.
            rest = Enum.drop(items, length(committed(items, at)))
            Intel.ingest(Repo.get!(Source, source.id), rest, @now)
            Intel.ingest(Repo.get!(Source, source.id), rest, @now)
            snapshot()
          end)

        assert resumed == whole
      end
    end
  end

  describe "source settings" do
    property "follow the model: a new feed has no cursor, and only a connection test sets the API root" do
      check all steps <- list_of(step(), min_length: 1, max_length: 6), max_runs: runs(:db) do
        rolled_back(fn ->
          model = %{url: taxii_url(1), collection_id: "c1", api_root: taxii_url(1), cursor: nil}

          source =
            source_fixture(%{
              connector: "taxii",
              config: %{
                "url" => model.url,
                "collection_id" => model.collection_id,
                "api_root" => model.api_root
              }
            })

          Enum.reduce(steps, model, fn step, model ->
            model = apply_step(step, source.id, model)
            stored = Repo.get!(Source, source.id)

            assert %{
                     url: stored.config["url"],
                     collection_id: stored.config["collection_id"],
                     api_root: stored.config["api_root"],
                     cursor: stored.cursor
                   } == model,
                   "after #{inspect(step)}"

            model
          end)
        end)
      end
    end
  end

  # A feed: reports on a few addresses and samples, so that values repeat, and cursors.
  defp feed do
    record =
      one_of([
        tuple({constant(:ip), integer(1..12), integer(0..100)}),
        tuple({constant(:sample), integer(1..4)})
      ])

    gen all parts <- list_of(frequency([{3, record}, {1, constant(:cursor)}]), max_length: 20) do
      parts
      |> Enum.with_index()
      |> Enum.flat_map(fn
        {:cursor, index} -> [{:cursor, %{"position" => index}}]
        {{:ip, n, confidence}, _index} -> [entry(:ipv4, "93.184.216.#{n}", confidence)]
        {{:sample, n}, _index} -> sample(n)
      end)
    end
  end

  defp entry(type, value, confidence),
    do: %{type: type, value: value, confidence: confidence, raw: %{"confidence" => confidence}}

  defp sample(n) do
    hash = &(:crypto.hash(&1, "sample #{n}") |> Base.encode16(case: :lower))
    sha256 = hash.(:sha256)

    for {type, algo} <- [md5: :md5, sha256: :sha256],
        do: Map.put(entry(type, hash.(algo), 90), :sample, sha256)
  end

  # The first `at` items, and then the stream raises.
  defp broken(items, at) do
    Stream.concat(Enum.take(items, at), Stream.map([:broken], fn _ -> raise BrokenError end))
  end

  # What a feed that breaks at `at` has stored: everything up to its last cursor before that.
  defp committed(items, at) do
    items
    |> Enum.take(at)
    |> Enum.reverse()
    |> Enum.drop_while(&(not match?({:cursor, _cursor}, &1)))
    |> Enum.reverse()
  end

  defp last_cursor(items) do
    case List.last(items) do
      {:cursor, cursor} -> cursor
      nil -> nil
    end
  end

  defp values(items),
    do: for(%{type: type, value: value} <- items, into: MapSet.new(), do: {type, value})

  defp stored_values, do: MapSet.new(Repo.all(from o in Observable, select: {o.type, o.value}))

  defp snapshot do
    %{
      cursor: Repo.one(from s in Source, select: s.cursor),
      observables:
        Repo.all(
          from o in Observable,
            order_by: [o.type, o.value],
            select: {o.type, o.value, o.score, o.verdict, o.first_seen, o.last_seen, o.expires_at}
        ),
      reports:
        Repo.all(
          from r in SourceReport,
            join: o in assoc(r, :observable),
            order_by: [o.type, o.value],
            select:
              {o.value, r.confidence, r.raw, r.partial, r.first_seen, r.last_seen, r.expires_at}
        ),
      links:
        Repo.all(
          from l in "observable_links",
            join: a in Observable,
            on: a.id == l.observable_id,
            join: b in Observable,
            on: b.id == l.linked_id,
            order_by: [a.value, b.value],
            select: {a.value, b.value}
        )
    }
  end

  defp taxii_url(n), do: "https://taxii#{n}.example/api1/"

  defp step do
    edit =
      one_of([
        tuple({constant(:url), integer(1..3)}),
        tuple({constant(:collection), integer(1..3)})
      ])

    one_of([
      edit,
      tuple({constant(:page_limit), integer(1..5_000)}),
      tuple({constant(:form_api_root), integer(1..3)}),
      constant(:test_connection),
      tuple({constant(:fetch), integer(1..1_000)}),
      # A fetch that was running while an admin saved the settings.
      tuple({constant(:edit_during_fetch), edit, integer(1..1_000)})
    ])
  end

  # A settings form sends the fields of `config_schema/0`, so never the API root.
  defp form(model, changes),
    do: Map.merge(%{"url" => model.url, "collection_id" => model.collection_id}, changes)

  defp save(id, form),
    do: Source |> Repo.get!(id) |> Source.config_changeset(form) |> Repo.update!()

  defp apply_step({:url, n}, id, model) do
    save(id, form(model, %{"url" => taxii_url(n)}))

    if taxii_url(n) == model.url,
      do: model,
      else: %{model | url: taxii_url(n), api_root: nil, cursor: nil}
  end

  defp apply_step({:collection, n}, id, model) do
    save(id, form(model, %{"collection_id" => "c#{n}"}))

    if "c#{n}" == model.collection_id,
      do: model,
      else: %{model | collection_id: "c#{n}", cursor: nil}
  end

  defp apply_step({:page_limit, limit}, id, model) do
    save(id, form(model, %{"page_limit" => limit}))
    model
  end

  defp apply_step({:form_api_root, n}, id, model) do
    save(id, form(model, %{"api_root" => "https://elsewhere#{n}.example/"}))
    model
  end

  # What the Sources page does with the result of `Taxii.test_connection/1`.
  defp apply_step(:test_connection, id, model) do
    source = Repo.get!(Source, id)
    source |> change(config: Map.put(source.config, "api_root", model.url)) |> Repo.update!()
    %{model | api_root: model.url}
  end

  defp apply_step({:fetch, n}, id, model) do
    Intel.ingest(Repo.get!(Source, id), [{:cursor, %{"position" => n}}], @now)
    %{model | cursor: %{"position" => n}}
  end

  defp apply_step({:edit_during_fetch, edit, n}, id, model) do
    fetching = Repo.get!(Source, id)
    edited = apply_step(edit, id, model)
    Intel.ingest(fetching, [{:cursor, %{"position" => n}}], @now)

    if {edited.url, edited.collection_id} == {model.url, model.collection_id},
      do: %{edited | cursor: %{"position" => n}},
      else: edited
  end
end
