defmodule Busybody.Blocklists.BreakerTest do
  # Not async: other tests store the same addresses.
  use Busybody.DataCase, async: false
  use ExUnitProperties

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.Generators, only: [runs: 1]
  import Busybody.SourcesFixtures

  alias Busybody.Audit.Event
  alias Busybody.{Blocklists, Intel, Sources}
  alias Busybody.Blocklists.{Blocklist, Row, Version, Versions}
  alias Busybody.Intel.{Observable, RescoreSourceWorker, RescoreWorker, SourceReport}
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

  # As `report/2`, but fast.
  defp report_many(source, first..last//1) do
    Repo.query!(
      """
      INSERT INTO observables (type, value, ip, tags, score, verdict, tlp, first_seen, last_seen, expires_at, inserted_at, updated_at)
      SELECT 'ipv4', host(ip), ip, '{}', 90, 'malicious', 'clear', now(), now(), now() + interval '1 day', now(), now()
      FROM (SELECT '45.2.0.0'::inet + n AS ip FROM generate_series($1::bigint, $2::bigint) n) numbers
      """,
      [first, last]
    )

    # The next statement checks a reference for each row, and must not read the whole table for it.
    Repo.query!("ANALYZE observables")

    Repo.query!(
      """
      INSERT INTO source_reports (observable_id, source_id, confidence, tlp, labels, raw, partial, first_seen, last_seen, expires_at, inserted_at, updated_at)
      SELECT id, $1, 90, 'clear', '{}', '{}', false, now(), now(), now() + interval '1 day', now(), now()
      FROM observables o WHERE NOT EXISTS (SELECT FROM source_reports r WHERE r.observable_id = o.id)
      """,
      [source.id]
    )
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

  defp seen(%{blocklist: blocklist}), do: Blocklists.preview(blocklist, @now).seen

  defp accept(context, seen),
    do: Blocklists.accept(context.scope, context.blocklist, seen, "New feed")

  defp voided do
    Repo.all(
      from e in Event,
        where: e.action == "blocklist.accept_void",
        order_by: e.id,
        select: e.details["why"]
    )
  end

  defp start_with(context, numbers) do
    report(context.source, numbers)
    compute(context.blocklist, @now)
    assert size(context) == Enum.count(numbers)
    changed_before(61)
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
      start_with(context, 1..100)
      Repo.update_all(Blocklist, set: [max_added: 30])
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

    test "counts together with the last hour", context do
      start_with(context, 1..100)
      report(context.source, 101..130)
      compute(context.blocklist, @now)
      report(context.source, 131..160)
      compute(context.blocklist, @now)
      assert size(context) == 130
      assert %{size: 160, added: 30} = held(context)

      changed_before(61)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {160, nil}
    end
  end

  describe "the changes of a day" do
    defp start_old_with(context, numbers) do
      start_with(context, numbers)
      changed_before(25 * 60)
    end

    # One change an hour. Returns the size after each.
    defp hourly(context, changes) do
      for change <- changes do
        change.()
        compute(context.blocklist, @now)
        changed_before(61)
        size(context)
      end
    end

    defp reports(context, ranges),
      do: for(numbers <- ranges, do: fn -> report(context.source, numbers) end)

    defp losses(context, ranges),
      do: for(numbers <- ranges, do: fn -> lose(context.source, numbers) end)

    test "are held when they more than double the list, by 40% each hour", context do
      start_old_with(context, 1..100)
      sizes = hourly(context, reports(context, [101..140, 141..196, 197..274]))
      assert sizes == [140, 196, 196]
      assert %{size: 274, added: 78} = held(context)

      changed_before(24 * 60)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {274, nil}
    end

    test "are applied up to twice the list", context do
      start_old_with(context, 1..100)
      assert hourly(context, reports(context, [101..150, 151..200])) == [150, 200]
      assert held(context) == nil
    end

    test "are held when more than half of the list leaves", context do
      start_old_with(context, 1..100)
      assert hourly(context, losses(context, [1..30, 31..50, 51..51])) == [70, 50, 50]
      assert %{removed: 1} = held(context)
    end

    test "are applied on a normal day", context do
      start_old_with(context, 1..200)

      hours =
        for hour <- 1..23 do
          fn ->
            report(context.source, (197 + 4 * hour)..(200 + 4 * hour))
            lose(context.source, (4 * hour - 3)..(4 * hour))
          end
        end

      assert hourly(context, hours) == List.duplicate(200, 23)
      assert held(context) == nil
    end

    test "are held when they add more than twice the new values of an hour", context do
      start_old_with(context, 1..100)
      Repo.update_all(Blocklist, set: [max_added: 30])
      sizes = hourly(context, reports(context, [101..130, 131..160, 161..161]))
      assert sizes == [130, 160, 160]
      assert %{added: 1} = held(context)
    end

    test "have the limits that an admin sets", context do
      start_old_with(context, 1..100)
      limits = %{day_growth: 60, day_shrinking: 20, day_added: 1_000}
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, limits, 100)
      compute(context.blocklist, @now)

      assert hourly(context, reports(context, [101..130, 131..161])) == [130, 130]
      assert %{added: 31} = held(context)

      lose(context.source, 131..161)
      assert hourly(context, losses(context, [1..20, 21..21])) == [110, 110]
      assert %{removed: 1} = held(context)
    end

    test "count anew once an admin accepts one", context do
      start_old_with(context, 1..100)
      assert hourly(context, losses(context, [1..30, 31..50, 51..55])) == [70, 50, 50]
      :ok = accept(context, seen(context))
      assert hourly(context, reports(context, [[], 101..120, 121..146])) == [45, 65, 65]
      assert %{added: 26} = held(context)
    end

    test "do not count anew when somebody saves the filter", context do
      start_old_with(context, 1..100)
      assert hourly(context, reports(context, [101..140])) == [140]
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, %{min_score: 71}, 140)
      assert hourly(context, reports(context, [[], 141..201])) == [140, 140]
      assert %{added: 61} = held(context)
    end

    # Narrows the filter to the values of a source with a higher confidence.
    defp narrow(context, size) do
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, %{min_score: 95}, size)
      hourly(context, [fn -> :ok end])
    end

    defp certain(context, numbers, all \\ 1..1_000) do
      source = source_fixture(%{confidence: 100})
      report(source, numbers)
      start_old_with(context, all)
      source
    end

    test "leave room for small ones after a filter took off most of the list", context do
      certain = certain(context, 1..250)
      more = fn -> Enum.each([certain, context.source], &report(&1, 1_001..1_050)) end
      rest = fn -> report(context.source, 1_051..1_400) end
      assert hourly(context, [fn -> Enum.each([more, rest], & &1.()) end]) == [1_400]
      assert narrow(context, 300) == [300]

      assert hourly(context, [fn -> report(certain, 1_501..1_525) end]) == [325]
      assert held(context) == nil
    end

    test "still count what a filter left of them", context do
      certain = certain(context, 1..100)
      assert hourly(context, [fn -> report(certain, 1_001..1_080) end]) == [1_080]
      assert narrow(context, 180) == [180]

      more = for numbers <- [1_081..1_100, 1_101..1_101], do: fn -> report(certain, numbers) end
      assert hourly(context, more) == [200, 200]
      assert %{added: 1} = held(context)
    end

    test "leave room for a small loss after a filter took off most of the list", context do
      certain = certain(context, 1..100)
      assert hourly(context, losses(context, [601..1_000])) == [600]
      assert hourly(context, [fn -> report(certain, 1_001..1_100) end]) == [700]
      assert narrow(context, 200) == [200]

      assert hourly(context, [fn -> lose(certain, 1..10) end]) == [190]
      assert held(context) == nil
      assert hourly(context, [fn -> lose(certain, 11..40) end]) == [190]
      assert %{removed: 30} = held(context)
    end

    test "count small losses in full after a filter took off most of the list", context do
      certain = certain(context, 1..98)
      steps = for n <- 901..920, do: [n]
      assert List.last(hourly(context, losses(context, steps))) == 980
      assert narrow(context, 98) == [98]

      # A tenth of the list stayed, so 2 of the 20 count: 49 of 100 values, and then 51.
      losses = for numbers <- [1..47, 48..49], do: fn -> lose(certain, numbers) end
      assert hourly(context, losses) == [51, 51]
      assert %{removed: 2} = held(context)
    end

    test "still count a loss in full after a filter took off only new values", context do
      certain = certain(context, 1..100, 1..100)
      lost = fn numbers -> fn -> Enum.each([certain, context.source], &lose(&1, numbers)) end end
      assert hourly(context, [lost.(1..40)]) == [60]
      assert hourly(context, reports(context, [101..128, 129..158])) == [88, 118]
      assert narrow(context, 60) == [60]

      assert hourly(context, [lost.(41..51)]) == [60]
      assert %{removed: 11} = held(context)
    end

    # Lowers the score from which the filter selects, which brings back `numbers`.
    defp bring_back(context, numbers) do
      report(source_fixture(%{confidence: 40}), numbers)
      wider = %{min_score: 10, verdicts: [:malicious, :suspicious, :unknown]}
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, wider, 100)
      assert hourly(context, [fn -> :ok end]) == [100]
    end

    test "do not count as lost what a filter brought back", context do
      start_old_with(context, 1..100)
      assert hourly(context, losses(context, [61..100])) == [60]
      bring_back(context, 61..100)

      assert hourly(context, losses(context, [1..45])) == [55]
      assert held(context) == nil
    end

    test "count once what left twice, and a filter brought back", context do
      start_old_with(context, 1..100)
      again = [fn -> report(source_fixture(%{confidence: 90}), 81..100) end]
      assert hourly(context, losses(context, [81..100]) ++ again) == [80, 100]

      Repo.update_all(from(r in SourceReport, where: r.source_id != ^context.source.id),
        set: [expires_at: @now]
      )

      assert hourly(context, losses(context, [81..100])) == [80]
      bring_back(context, 81..100)

      assert hourly(context, losses(context, [1..31])) == [100]
      assert %{removed: 31} = held(context)
    end

    test "leave room for small ones after own values took off most of the list", context do
      start_old_with(context, 1..1_000)
      assert hourly(context, reports(context, [1_001..1_400])) == [1_400]
      own = for net <- ~w(45.1.2.0/23 45.1.4.0/23), do: %{type: :ipv4_cidr, value: net}
      :ok = Blocklists.put_entries(context.scope, context.blocklist, :exclude, own)
      assert hourly(context, reports(context, [[], 1_501..1_525])) == [499, 524]
      assert held(context) == nil
    end

    test "count anew only on the list whose change was accepted, or withdrawn", context do
      start_old_with(context, 1..100)
      {other, _token} = blocklist_fixture(context.scope, %{min_score: 95})
      certain = source_fixture(%{confidence: 100})
      report(certain, 501..530)
      compute(other, @now)

      counted = fn ->
        Repo.all(from v in Version, where: v.blocklist_id == ^other.id, select: v.counted_added)
      end

      assert counted.() == [30]

      report(context.source, 201..300)
      compute(context.blocklist, @now)
      :ok = accept(context, seen(context))
      compute(context.blocklist, @now)
      assert {size(context), counted.()} == {230, [30]}

      :ok = Sources.withdraw(context.scope, context.source.id, "Poisoned", @now)
      Intel.rescore_source(context.source.id, @now)
      assert {size(context), counted.()} == {30, [30]}
    end

    test "count anew on a list that lost values to a withdrawal", context do
      start_old_with(context, 1..100)
      other = source_fixture(%{confidence: 90})
      unused = source_fixture(%{confidence: 90})
      assert hourly(context, [fn -> report(other, 101..140) end]) == [140]
      assert hourly(context, [fn -> report(other, 141..190) end]) == [190]

      :ok = Sources.withdraw(context.scope, unused.id, "Poisoned", @now)
      Intel.rescore_source(unused.id, @now)
      assert hourly(context, reports(context, [201..220])) == [190]
      assert %{added: 20} = held(context)

      :ok = Sources.withdraw(context.scope, other.id, "Poisoned", @now)
      Intel.rescore_source(other.id, @now)
      assert hourly(context, reports(context, [[], 221..230])) == [120, 130]
      assert held(context) == nil
    end

    test "have no limit in percent while a list first fills, whatever people add or take off",
         context do
      assert hourly(context, reports(context, [1..100, 101..140])) == [100, 140]

      own = [%{type: :ipv4, value: address(900)}]
      :ok = Blocklists.put_entries(context.scope, context.blocklist, :include, own)
      assert hourly(context, reports(context, [141..200])) == [201]

      for n <- 1..3,
          do:
            Intel.mark_false_positive(context.scope, Repo.get_by!(Observable, value: address(n)))

      assert hourly(context, reports(context, [201..290])) == [288]
      assert held(context) == nil
    end
  end

  describe "a held change" do
    setup context do
      start_with(context, 1..100)
      report(context.source, 101..200)
      compute(context.blocklist, @now)
      %{seen: seen(context)}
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

      :ok = accept(context, context.seen)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {200, nil}
      assert voided() == []

      report(context.source, 201..290)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {290, nil}

      assert Blocklists.accept(context.scope, context.blocklist, context.seen, "Again") ==
               {:error, :changed}
    end

    test "is applied although a fetch only changed dates, or a source that isn't on the list",
         context do
      later = DateTime.add(@now, 1, :hour)
      entries = for n <- 1..200, do: %{type: :ipv4, value: address(n), raw: %{}}
      Intel.ingest(context.source, entries, later)
      report(source_fixture(%{confidence: 10}), 301..400)

      :ok = accept(context, context.seen)
      compute(context.blocklist, later)
      assert {size(context), held(context)} == {200, nil}
    end

    test "stays held when other values would be added than the admin saw", context do
      lose(context.source, [200])
      report(context.source, [201])
      :ok = accept(context, context.seen)
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 100, void: :added, expected: nil} = held(context)
      assert voided() == ["added"]

      compute(context.blocklist, @now)
      assert %{void: :added} = held(context)

      :ok = accept(context, seen(context))
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {200, nil}
    end

    test "stays held when only a confidence was raised, which adds a value", context do
      low = source_fixture(%{confidence: 40})
      report(low, [201])
      seen = seen(context)
      assert seen.added == 100

      Repo.update_all(from(r in SourceReport, where: r.source_id == ^low.id),
        set: [confidence: 95]
      )

      Intel.rescore(@now)
      :ok = accept(context, seen)
      compute(context.blocklist, @now)
      assert %{added: 101, void: :added} = held(context)
    end

    test "is applied when up to 20 more values leave than the admin saw", context do
      lose(context.source, 1..20)
      :ok = accept(context, context.seen)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {180, nil}
    end

    test "stays held when 21 more values would leave than the admin saw", context do
      lose(context.source, 1..21)
      :ok = accept(context, context.seen)
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{removed: 21, void: :removed} = held(context)
      assert voided() == ["removed"]
    end

    test "stays held when the acceptance is 10 minutes old", context do
      :ok = accept(context, %{context.seen | at: DateTime.add(context.seen.at, -10, :minute)})
      compute(context.blocklist, @now)
      assert %{added: 100, void: :late} = held(context)
      assert voided() == ["late"]
    end

    test "stays held when the filter is saved, also with other limits", context do
      limits = %{max_growth: 1_000, max_added: 1_000_000}

      for attrs <- [%{}, limits] do
        {:ok, _} = Blocklists.update(context.scope, context.blocklist, attrs, 200)
        compute(context.blocklist, @now)
        compute(context.blocklist, @now)
      end

      assert size(context) == 100
      assert %{added: 100, expected: nil} = held(context)

      :ok = accept(context, seen(context))
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {200, nil}
    end

    test "stays held when a saved filter makes it small, until it is gone", context do
      lose(context.source, 111..200)
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, %{min_score: 71}, 110)
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 10} = held(context)

      lose(context.source, 101..110)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {100, nil}
    end
  end

  describe "saving the filter" do
    setup context do
      start_with(context, 1..100)
      report(source_fixture(%{confidence: 40}), 501..600)
      %{wider: %{min_score: 10, verdicts: [:malicious, :suspicious, :unknown]}}
    end

    defp fetched(context, numbers) do
      report(context.source, numbers)
      Versions.enqueue(:fetch)
    end

    defp save(context, attrs) do
      filter = context.blocklist |> Repo.reload!() |> struct!(attrs)
      size = Blocklists.count(filter, DateTime.utc_now())
      {:ok, _} = Blocklists.update(context.scope, context.blocklist, attrs, size)
    end

    test "unchanged does not let in a bad fetch that waits", context do
      fetched(context, 101..200)
      save(context, %{})
      assert %{added: 100, expected: nil} = held(context)

      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 100} = held(context)
    end

    test "with another filter does not let it in either, and saves the filter", context do
      fetched(context, 101..200)
      save(context, context.wider)
      assert %{added: 100} = held(context)
      assert Repo.reload!(context.blocklist).min_score == 10

      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 200} = held(context)
    end

    test "does not let in what a fetch has stored that still runs", context do
      run = %FetchRun{source_id: context.source.id, status: :running, started_at: @now}
      Repo.insert!(run)
      report(context.source, 101..200)
      save(context, %{})
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 100, causes: [:fetch | _]} = held(context)

      assert Repo.all(
               from e in Event, where: e.action == "blocklist.hold", select: e.details["causes"]
             ) == [["fetch"]]
    end

    # As a rescoring that has stored its first values, and still runs.
    defp rescored(context, numbers, job, state) do
      Repo.insert!(Ecto.Changeset.change(job, state: state, attempt: 1, attempted_at: @now))
      report(context.source, numbers)
    end

    test "does not let in what the nightly rescoring has changed so far, or before it failed",
         context do
      for {state, numbers} <- [{"executing", 101..160}, {"discarded", 161..200}] do
        Repo.delete_all(Oban.Job)
        rescored(context, numbers, RescoreWorker.new(%{}), state)
        save(context, %{})
        compute(context.blocklist, @now)
      end

      assert size(context) == 100
      assert %{added: 100, causes: [:rescoring | _]} = held(context)
    end

    test "does not let in what a rescoring changed before it failed for good", context do
      rescored(context, 101..200, RescoreWorker.new(%{}), "discarded")
      save(context, %{})
      assert size(context) == 100
      assert %{added: 100, causes: [:rescoring]} = held(context)
    end

    test "does not let in what a restoring job has changed so far, which its end does", context do
      job = RescoreSourceWorker.new(%{source_id: context.source.id})
      rescored(context, 101..200, job, "executing")
      save(context, %{})
      compute(context.blocklist, @now)
      assert size(context) == 100
      assert %{added: 100, causes: [:restoring | _]} = held(context)

      Intel.rescore_source(context.source.id, @now)
      assert {size(context), held(context)} == {200, nil}
    end

    test "needs no computation once the rescoring has ended", context do
      rescored(context, [], RescoreWorker.new(%{}), "completed")
      assert Blocklists.waiting(Repo.reload!(context.blocklist), @now) == nil
      assert Intel.rescoring() == []
    end

    test "counts a small change that waits as one of the last hour", context do
      fetched(context, 101..140)
      save(context, %{})
      assert {size(context), held(context)} == {140, nil}
      compute(context.blocklist, @now)

      fetched(context, 141..151)
      save(context, %{})
      assert size(context) == 140
      assert %{added: 11} = held(context)
    end

    test "is applied on a quiet list, without another computation in the save", context do
      parent = self()
      handler = {__MODULE__, make_ref()}

      :telemetry.attach(
        handler,
        [:busybody, :repo, :query],
        fn _event, _measurements, %{query: query}, _config ->
          if query =~ "blocklist_next", do: send(parent, :computed)
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler) end)

      save(context, context.wider)
      refute_received :computed

      compute(context.blocklist, @now)
      assert_received :computed
      assert {size(context), held(context)} == {200, nil}
    end
  end

  test "only an admin changes the limits", context do
    analyst = user_scope_fixture(user_fixture(%{role: :analyst}))
    limits = %{max_growth: 1_000, max_shrinking: 100, max_added: 1_000_000}

    {:ok, _} = Blocklists.update(analyst, context.blocklist, Map.put(limits, :name, "Mine"), 0)
    blocklist = Repo.reload!(context.blocklist)
    assert Map.take(blocklist, Map.keys(limits)) == Map.take(%Blocklist{}, Map.keys(limits))
    assert blocklist.name == "Mine"

    {:ok, _} = Blocklists.update(context.scope, blocklist, limits, 0)
    assert Map.take(Repo.reload!(blocklist), Map.keys(limits)) == limits
  end

  describe "a list that has never held a value" do
    test "fills up to the number of new values at once", context do
      report_many(context.source, 1..9_999)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {9_999, nil}
    end

    test "is held when more come at once", context do
      report_many(context.source, 1..10_001)
      compute(context.blocklist, @now)
      assert size(context) == 0
      assert %{added: 10_001} = held(context)
    end

    test "fills in slices, up to the same number in an hour", context do
      for numbers <- [1..10, 11..5_000, 5_001..9_999] do
        report_many(context.source, numbers)
        compute(context.blocklist, @now)
      end

      assert {size(context), held(context)} == {9_999, nil}

      report_many(context.source, 10_000..10_001)
      compute(context.blocklist, @now)
      assert size(context) == 9_999
      assert %{added: 2} = held(context)
    end

    test "still fills after people took something off", context do
      report(context.source, 1..100)
      compute(context.blocklist, @now)
      Intel.mark_false_positive(context.scope, Repo.get_by!(Observable, value: address(1)))
      report(context.source, 101..200)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {199, nil}
    end

    test "is held when it loses more than half in its first hour", context do
      report(context.source, 1..400)
      compute(context.blocklist, @now)
      lose(context.source, 1..200)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {200, nil}

      lose(context.source, 201..399)
      compute(context.blocklist, @now)
      assert size(context) == 200
      assert %{size: 1, removed: 199} = held(context)
    end
  end

  describe "a list that became empty" do
    setup context do
      report(context.source, 1..30)
      compute(context.blocklist, @now)
      :ok = Sources.withdraw(context.scope, context.source.id, "Poisoned", @now)
      Intel.rescore_source(context.source.id, @now)
      assert size(context) == 0
      %{other: source_fixture(%{confidence: 90})}
    end

    test "is held when 20 values come", context do
      changed_before(61)
      report(context.other, 101..119)
      compute(context.blocklist, @now)
      assert {size(context), held(context)} == {19, nil}

      report(context.other, [120])
      compute(context.blocklist, @now)
      assert %{added: 1} = held(context)
    end

    test "is held when 20 values come, also after its versions are deleted", context do
      Repo.delete_all(Version)
      report(context.other, 101..120)
      compute(context.blocklist, @now)
      assert size(context) == 0
      assert %{added: 20} = held(context)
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

    test "to the own values is applied in time on a new list", context do
      start_with(context, 1..1_000)
      own = for n <- 1..300, do: %{type: :ipv4, value: address(n)}
      exclude = fn -> Blocklists.put_entries(context.scope, context.blocklist, :exclude, own) end
      {microseconds, :ok} = :timer.tc(exclude)
      assert size(context) == 700
      assert microseconds < 5_000_000
    end

    test "to the own values is not compiled by PostgreSQL first", context do
      start_with(context, 1..30)
      jit = fn -> Repo.query!("SHOW jit").rows end
      before = jit.()
      parent = self()
      handler = {__MODULE__, make_ref()}

      :telemetry.attach(
        handler,
        [:busybody, :repo, :query],
        fn _event, _measurements, %{query: query}, _config ->
          if query =~ ~s(UPDATE "blocklist_rows"), do: send(parent, {:jit, jit.()})
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler) end)

      own = [%{type: :ipv4, value: address(1)}]
      :ok = Blocklists.put_entries(context.scope, context.blocklist, :exclude, own)
      assert_received {:jit, [["off"]]}
      assert jit.() == before
    end

    test "to a large source, by restoring it, is applied in time", context do
      source_id = context.source.id

      report_many(context.source, 1..20_000)

      # So little memory, and known sizes, that PostgreSQL plans as it does for a much larger source.
      Repo.query!("SET LOCAL work_mem = '64kB'")
      Repo.query!("ANALYZE source_reports")

      now = DateTime.utc_now()
      compute(context.blocklist, now)
      :ok = Sources.withdraw(context.scope, source_id, "Poisoned", now)
      Intel.rescore_source(source_id, now)
      :ok = Sources.restore(context.scope, source_id)

      {microseconds, :ok} = :timer.tc(fn -> Intel.rescore_source(source_id, now) end)
      assert {size(context), held(context)} == {20_000, nil}
      assert microseconds < 20_000_000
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
