defmodule Busybody.Blocklists.BreakerTest do
  # Not async: the end of any fetch voids an acceptance.
  use Busybody.DataCase, async: false
  use ExUnitProperties

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.Generators, only: [runs: 1]
  import Busybody.SourcesFixtures

  alias Busybody.Audit.Event
  alias Busybody.{Blocklists, Intel, Sources}
  alias Busybody.Blocklists.{Blocklist, Row, Version, Versions}
  alias Busybody.Intel.{Observable, SourceReport}
  alias Busybody.Sources.FetchRun

  @now ~U[2026-12-20 12:00:00.000000Z]

  setup do
    user = user_scope_fixture()
    scope = %{user | user: %{user.user | role: :admin}}
    {blocklist, _token} = blocklist_fixture(scope)
    source = source_fixture(%{confidence: 90})
    %{scope: scope, blocklist: blocklist, source: source}
  end

  defp report(source, numbers) do
    entries = for n <- numbers, do: %{type: :ipv4, value: address(n), raw: %{}}
    Intel.ingest(source, entries, @now)
  end

  defp address(n), do: "45.1.#{div(n, 250)}.#{rem(n, 250) + 1}"

  defp lose(source, numbers) do
    ids =
      Repo.all(
        from o in Observable, where: o.value in ^Enum.map(numbers, &address/1), select: o.id
      )

    reports = from r in SourceReport, where: r.source_id == ^source.id and r.observable_id in ^ids
    Repo.update_all(reports, set: [expires_at: @now])
    Repo.update_all(from(o in Observable, where: o.id in ^ids), set: [expires_at: @now])
  end

  defp size(%{blocklist: blocklist}) do
    Repo.aggregate(
      from(r in Row, where: r.blocklist_id == ^blocklist.id and is_nil(r.removed)),
      :count
    )
  end

  defp held(%{blocklist: blocklist}), do: Repo.reload!(blocklist).held

  defp earlier(minutes) do
    at = DateTime.add(DateTime.utc_now(), -minutes, :minute)
    Repo.update_all(Version, set: [inserted_at: at])
  end

  defp start_with(context, numbers) do
    report(context.source, numbers)
    compute(context.blocklist, @now)
    assert size(context) == Enum.count(numbers)
  end

  describe "what a fetch changes" do
    test "is held when it adds more than half of the list", context do
      start_with(context, 1..100)
      report(context.source, 101..151)
      Versions.enqueue(:fetch)
      compute(context.blocklist, @now)

      assert size(context) == 100
      assert %{size: 151, added: 51, removed: 0, causes: [:fetch], expected: nil} = held(context)
    end

    test "is applied up to half", context do
      start_with(context, 1..100)
      report(context.source, 101..150)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {150, nil}
    end

    test "is held when all values are replaced, although the size stays", context do
      start_with(context, 1..100)
      lose(context.source, 1..100)
      report(context.source, 201..300)
      compute(context.blocklist, @now)
      assert %{size: 100, added: 100, removed: 100} = held(context)
    end

    test "is held when it adds too many values, however long the list is", context do
      Repo.update_all(Blocklist, set: [max_added: 30])
      start_with(context, 1..100)
      report(context.source, 101..131)
      compute(context.blocklist, @now)
      assert %{added: 31} = held(context)
    end

    test "is applied on a short list, unless the list becomes empty", context do
      start_with(context, 1..5)
      report(context.source, 6..15)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {15, nil}

      lose(context.source, 1..15)
      compute(context.blocklist, @now)
      assert size(context) == 15
      assert %{size: 0, removed: 15} = held(context)
    end

    test "is applied on an empty list, up to the number of new values", context do
      Repo.update_all(Blocklist, set: [max_added: 100])
      start_with(context, [])
      report(context.source, 1..60)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {60, nil}

      report(context.source, 61..101)
      compute(context.blocklist, @now)
      assert size(context) == 60
      assert %{size: 101, added: 41} = held(context)
    end

    test "counts together with the last hour", context do
      start_with(context, 1..100)
      report(context.source, 101..130)
      compute(context.blocklist, @now)
      report(context.source, 131..160)
      compute(context.blocklist, @now)
      assert size(context) == 130
      assert %{size: 160, added: 30} = held(context)

      earlier(61)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {160, nil}
    end
  end

  describe "a held change" do
    setup context do
      start_with(context, 1..100)
      report(context.source, 101..200)
      compute(context.blocklist, @now)
      %{seen: %{at: DateTime.utc_now(), size: 200, added: 100, removed: 0}}
    end

    test "is recorded once, and its numbers follow", context do
      since = held(context).since
      report(context.source, 201..210)
      compute(context.blocklist, @now)
      assert %{since: ^since, added: 110} = held(context)

      assert [%{actor: "busybody", details: %{"added" => 100, "size" => 200}}] =
               Repo.all(from e in Event, where: e.action == "blocklist.hold")
    end

    test "leaves what people take off to go at once", context do
      Intel.mark_false_positive(context.scope, Repo.get_by!(Observable, value: address(1)))
      assert size(context) == 99
      assert held(context)
    end

    @tag :property_db
    property "serves what was there, minus what people took off", context do
      check all numbers <- uniq_list_of(integer(1..200), max_length: 5), max_runs: runs(:db) do
        rolled_back(fn ->
          own = for n <- numbers, do: %{type: :ipv4, value: address(n)}
          :ok = Blocklists.put_entries(context.scope, context.blocklist, :exclude, own)
          compute(context.blocklist, @now)

          current = from r in Row, where: is_nil(r.removed), select: r.value
          expected = Enum.map(Enum.to_list(1..100) -- numbers, &address/1)
          assert Enum.sort(Repo.all(current)) == Enum.sort(expected)
          assert held(context)
        end)
      end
    end

    test "ends when the change is gone", context do
      lose(context.source, 101..200)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {100, nil}
    end

    test "is applied once an admin accepts it, and does not count after that", context do
      assert Blocklists.accept(context.scope, context.blocklist, context.seen, " ") ==
               {:error, :no_reason}

      :ok = Blocklists.accept(context.scope, context.blocklist, context.seen, "New feed")
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {200, nil}

      report(context.source, 201..290)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {290, nil}

      assert Blocklists.accept(context.scope, context.blocklist, context.seen, "Again") ==
               {:error, :changed}
    end

    test "stays held when it grew after the admin saw it", context do
      report(context.source, 201..221)
      :ok = Blocklists.accept(context.scope, context.blocklist, context.seen, "New feed")
      compute(context.blocklist, @now)
      assert %{added: 121} = held(context)

      lose(context.source, 201..221)
      compute(context.blocklist, @now)
      assert %{added: 100} = held(context)
    end

    test "stays held when a fetch ended after the admin saw it", context do
      Repo.insert!(%FetchRun{
        source_id: context.source.id,
        status: :ok,
        started_at: context.seen.at,
        finished_at: DateTime.add(context.seen.at, 1, :second)
      })

      :ok = Blocklists.accept(context.scope, context.blocklist, context.seen, "New feed")
      compute(context.blocklist, @now)
      assert %{added: 100} = held(context)
    end

    test "stays held when the acceptance is 10 minutes old", context do
      seen = %{context.seen | at: DateTime.add(context.seen.at, -10, :minute)}
      :ok = Blocklists.accept(context.scope, context.blocklist, seen, "New feed")
      compute(context.blocklist, @now)
      assert %{added: 100} = held(context)
    end
  end

  describe "what a person does" do
    test "to the filter is applied when the size is what they saw", context do
      start_with(context, 1..100)
      report(source_fixture(%{confidence: 40}), 101..300)

      {:ok, _} =
        Blocklists.update(
          context.scope,
          context.blocklist,
          %{min_score: 10, verdicts: [:malicious, :suspicious, :unknown]},
          300
        )

      Versions.enqueue(:fetch)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {300, nil}
    end

    test "to the filter is held when a bad fetch comes with it", context do
      start_with(context, 1..100)
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, %{min_score: 71}, 100)
      report(context.source, 101..300)
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{size: 300, expected: 100} = held(context)
    end

    test "to the own values is applied, also when the rest is held", context do
      start_with(context, 1..100)
      report(context.source, 101..200)

      own = for n <- 501..600, do: %{type: :ipv4, value: address(n)}
      :ok = Blocklists.put_entries(context.scope, context.blocklist, :include, own)
      compute(context.blocklist, @now)
      assert size(context) == 200
      assert %{size: 300, added: 100} = held(context)
    end

    test "to a source, by withdrawing and restoring it, is applied", context do
      report(context.source, 1..100)
      other = source_fixture(%{confidence: 90})
      report(other, 101..110)
      compute(context.blocklist, @now)

      :ok = Sources.withdraw(context.scope, context.source.id, "Poisoned", @now)
      Intel.rescore_source(context.source.id, @now)
      assert {size(context), held(context)} == {10, nil}

      :ok = Sources.restore(context.scope, context.source.id)
      Intel.rescore_source(context.source.id, @now)
      assert {size(context), held(context)} == {110, nil}
    end

    test "to a source may empty the list", context do
      start_with(context, 1..30)
      :ok = Sources.withdraw(context.scope, context.source.id, "Poisoned", @now)
      Intel.rescore_source(context.source.id, @now)
      assert {size(context), held(context)} == {0, nil}
    end

    test "to a source leaves held what another one lost", context do
      other = source_fixture(%{confidence: 90})
      report(context.source, 1..50)
      report(other, 51..100)
      compute(context.blocklist, @now)

      lose(other, 51..100)
      :ok = Sources.withdraw(context.scope, context.source.id, "Poisoned", @now)
      Intel.rescore_source(context.source.id, @now)
      assert size(context) == 50
      assert %{size: 0, removed: 50} = held(context)
    end
  end
end
