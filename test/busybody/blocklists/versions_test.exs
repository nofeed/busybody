defmodule Busybody.Blocklists.VersionsTest do
  # Not async: the runs store addresses that other tests store too.
  use Busybody.DataCase, async: false
  use ExUnitProperties
  use Oban.Testing, repo: Busybody.Repo

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.Generators, except: [observable: 1]
  import Busybody.SourcesFixtures

  alias Busybody.{Allowlist, Blocklists, Extractor, Intel, Sources}

  alias Busybody.Blocklists.{
    Blocklist,
    ComputeWorker,
    Contents,
    ExpiryWorker,
    Row,
    Version,
    Versions
  }

  alias Busybody.Intel.{Normalise, Observable, SourceReport}
  alias Busybody.Sources.HTTP

  @now ~U[2026-12-20 12:00:00.000000Z]

  setup do
    scope = user_scope_fixture()

    {blocklist, _token} =
      blocklist_fixture(scope, %{
        types: Normalise.types(),
        verdicts: [:malicious, :suspicious, :unknown],
        min_score: 0
      })

    source = source_fixture(%{confidence: 90, min_ipv4_prefix: 12})
    %{scope: scope, blocklist: blocklist, source: source}
  end

  defp ingest(source, texts, attrs \\ %{}) do
    entries =
      for match <- extract(texts),
          do: Map.merge(%{type: match.type, value: match.value, raw: %{}}, attrs)

    Intel.ingest(source, entries, @now)
  end

  defp extract(texts), do: texts |> Enum.join("\n") |> Extractor.extract()

  defp observable(value), do: Repo.get_by!(Observable, value: value)

  defp put(context, kind, texts),
    do: Blocklists.put_entries(context.scope, context.blocklist, kind, extract(texts))

  defp stored(%{blocklist: blocklist}) do
    Repo.all(
      from r in Row,
        where: r.blocklist_id == ^blocklist.id and is_nil(r.removed),
        order_by: [r.type, r.value],
        select: map(r, [:type, :value, :score, :last_seen, :expires_at])
    )
  end

  defp values(context), do: context |> stored() |> Enum.map(& &1.value) |> Enum.sort()

  defp expected(%{blocklist: blocklist}) do
    contents = Contents.query(blocklist, @now)

    Repo.all(
      from c in contents,
        order_by: [c.type, c.value],
        select: map(c, [:type, :value, :score, :last_seen, :expires_at])
    )
  end

  defp compute_all(cause, now) do
    Versions.enqueue(cause)
    Versions.compute(now)
  end

  defp versions(%{blocklist: blocklist}) do
    Repo.all(
      from v in Version,
        where: v.blocklist_id == ^blocklist.id,
        order_by: v.number,
        select: {v.number, v.causes, v.size, v.added, v.removed}
    )
  end

  defp times(%{blocklist: blocklist}) do
    blocklist = Repo.reload!(blocklist)
    {blocklist.values_changed_at, blocklist.rows_changed_at}
  end

  defp waiting, do: for(job <- all_enqueued(worker: ComputeWorker), do: job.args["blocklist_id"])

  describe "what is stored" do
    @describetag :property_db

    property "is what the filter and the own values give, after any removal too", context do
      check all {never_block, candidates} <- feed_case(),
                own <- list_of(boolean(), length: length(candidates)),
                ways <- list_of(member_of([:false_positive, :exclude, :never_block]), length: 6),
                max_runs: runs(:db) do
        rolled_back(fn ->
          texts = Enum.map(candidates, &elem(&1, 1))
          ingest(context.source, texts)

          for {text, true} <- Enum.zip(texts, own), match <- extract([text]) do
            Blocklists.put_entries(context.scope, context.blocklist, :include, [match])
          end

          compute_all(:fetch, @now)
          assert stored(context) == expected(context)

          for {{_type, text, _preset}, way} <- Enum.zip(never_block, ways) do
            take_off(context, way, extract([text]))
            assert stored(context) == expected(context)
          end

          for %{kind: :include, id: id} <-
                Blocklists.get!(context.scope, "#{context.blocklist.id}").entries do
            Blocklists.delete_entry(context.scope, context.blocklist, "#{id}")
          end

          assert stored(context) == expected(context)

          before = versions(context)
          compute_all(:fetch, @now)
          assert versions(context) == before
        end)
      end
    end

    defp take_off(context, :exclude, matches),
      do: Blocklists.put_entries(context.scope, context.blocklist, :exclude, matches)

    defp take_off(context, :never_block, matches),
      do:
        Allowlist.add(
          %{context.scope | user: %{context.scope.user | role: :admin}},
          matches,
          "Ours"
        )

    defp take_off(context, :false_positive, matches) do
      for %{type: type, value: value} <- matches,
          observable = Repo.get_by(Observable, type: type, value: value),
          do: Intel.mark_false_positive(context.scope, observable)
    end

    test "is checked whole when many values are added to the never-block list", context do
      ingest(context.source, ["8.8.8.8", "9.9.9.9", "www.evil.zz"])
      compute_all(:fetch, @now)
      others = for n <- 1..150, do: "11.0.0.#{n}"
      take_off(context, :never_block, extract(["8.8.8.8", "evil.zz" | others]))
      assert values(context) == ["9.9.9.9"]
    end
  end

  describe "a version" do
    test "says what caused it, and how many values came and left", context do
      compute_all(:edit, @now)
      ingest(context.source, ["8.8.8.8", "9.9.9.9", "8.8.4.4"])
      compute_all(:fetch, @now)
      Intel.mark_false_positive(context.scope, observable("8.8.8.8"))
      put(context, :exclude, ["9.9.9.9"])

      assert versions(context) == [
               {1, [:edit], 0, 0, 0},
               {2, [:fetch], 3, 3, 0},
               {3, [:false_positive], 2, 0, 1},
               {4, [:edit], 1, 0, 1}
             ]
    end

    test "is not made when only dates change, or nothing", context do
      ingest(context.source, ["8.8.8.8"])
      compute_all(:fetch, @now)
      {values_at, rows_at} = times(context)
      compute_all(:fetch, @now)
      assert times(context) == {values_at, rows_at}

      later = DateTime.add(@now, 1, :hour)
      Intel.ingest(context.source, [%{type: :ipv4, value: "8.8.8.8", raw: %{}}], later)
      compute_all(:fetch, later)

      assert [%{last_seen: ^later}] = stored(context)
      assert {^values_at, changed_at} = times(context)
      assert DateTime.after?(changed_at, rows_at)
      assert [{1, [:fetch], 1, 1, 0}] = versions(context)
    end

    test "is later than the one before, also when the clock was set back", context do
      compute_all(:edit, @now)
      ahead = ~U[2099-01-01 00:00:00.000000Z]
      Repo.update_all(Blocklist, set: [values_changed_at: ahead, rows_changed_at: ahead])
      ingest(context.source, ["8.8.8.8"])
      compute_all(:fetch, @now)
      next = ~U[2099-01-01 00:00:00.000001Z]
      assert times(context) == {next, next}
    end

    test "still has its values after the next one", context do
      ingest(context.source, ["8.8.8.8", "9.9.9.9"])
      compute_all(:fetch, @now)
      Intel.mark_false_positive(context.scope, observable("8.8.8.8"))

      first = from r in Row, where: r.added <= 1 and (is_nil(r.removed) or r.removed > 1)
      assert Repo.aggregate(first, :count) == 2

      now = DateTime.utc_now()
      assert Versions.prune(DateTime.add(now, 89, :day)) == 0
      assert Versions.prune(DateTime.add(now, 91, :day)) == 1
      assert values(context) == ["9.9.9.9"]
    end

    test "is listed with what it added and removed, until 90 days later", context do
      ingest(context.source, ["8.8.8.8", "9.9.9.9"])
      compute_all(:fetch, @now)
      Intel.mark_false_positive(context.scope, observable("8.8.8.8"))
      put(context, :include, ["1.1.1.1"])
      compute_all(:edit, @now)

      changes = Blocklists.recent_changes(context.blocklist)

      assert for(c <- changes, do: {c.causes, c.size, texts(Blocklists.changed_values(c))}) == [
               {[:edit], 2, %{added: ["1.1.1.1"], removed: []}},
               {[:false_positive], 1, %{added: [], removed: ["8.8.8.8"]}},
               {[:fetch], 2, %{added: ["8.8.8.8", "9.9.9.9"], removed: []}}
             ]

      changed_before(91 * 24 * 60)
      assert Blocklists.recent_changes(context.blocklist) == []
      assert :ok = perform_job(Blocklists.PruneWorker, %{})
      assert [%{number: 3}] = Repo.all(Version)
      assert context.blocklist |> Repo.reload!() |> Blocklists.size() == 2
    end

    test "has only the values of its own list", context do
      {other, _token} = blocklist_fixture(context.scope)
      put(context, :include, ["1.1.1.1"])
      put(%{context | blocklist: other}, :include, ["9.9.9.9"])
      compute_all(:edit, @now)
      put(context, :exclude, ["1.1.1.1"])
      put(%{context | blocklist: other}, :exclude, ["9.9.9.9"])

      changes = Enum.flat_map([context.blocklist, other], &Blocklists.recent_changes/1)

      assert for(c <- changes, do: {c.number, texts(Blocklists.changed_values(c))}) == [
               {2, %{added: [], removed: ["1.1.1.1"]}},
               {1, %{added: ["1.1.1.1"], removed: []}},
               {2, %{added: [], removed: ["9.9.9.9"]}},
               {1, %{added: ["9.9.9.9"], removed: []}}
             ]
    end

    defp texts(values),
      do: Map.new(values, fn {key, values} -> {key, Enum.map(values, & &1.value)} end)
  end

  describe "a pull" do
    setup context do
      values = for a <- 1..101, b <- 1..100, do: %{type: :ipv4, value: "45.1.#{a}.#{b}"}
      Blocklists.put_entries(context.scope, context.blocklist, :include, values)
      compute(context.blocklist, @now)
      %{blocklist: Repo.reload!(context.blocklist), values: Enum.map(values, & &1.value)}
    end

    test "gets the version it started, whatever comes and leaves meanwhile", context do
      %{blocklist: blocklist, values: values} = context
      now = DateTime.utc_now()
      first = Blocklists.page(blocklist, nil, now)

      put(context, :exclude, ["45.1.1.1", "45.1.99.99"])
      put(context, :include, ["45.1.99.200"])
      compute(blocklist, @now)

      second = Blocklists.page(blocklist, List.last(first), now)
      third = Blocklists.page(blocklist, List.last(second), now)
      assert Enum.map([first, second, third], &length/1) == [5_000, 5_000, 100]
      assert for(row <- first ++ second ++ third, do: row.value) == Enum.sort(values)

      assert blocklist |> pulled(@now) |> Enum.map(& &1.value) ==
               Enum.sort(["45.1.99.200" | values -- ["45.1.1.1", "45.1.99.99"]])
    end

    test "fails when the blocklist is deleted, instead of ending early", context do
      %{scope: scope, blocklist: blocklist} = context
      now = DateTime.utc_now()
      first = Blocklists.page(blocklist, nil, now)
      Blocklists.delete(%{scope | user: %{scope.user | role: :admin}}, blocklist)
      assert_raise RuntimeError, fn -> Blocklists.page(blocklist, List.last(first), now) end
    end

    test "fails after 10 minutes, when its rows may be gone", context do
      read_at = DateTime.add(DateTime.utc_now(), -10, :minute)
      assert [_ | _] = Blocklists.page(context.blocklist, nil, DateTime.add(read_at, 5))
      assert_raise RuntimeError, fn -> Blocklists.page(context.blocklist, nil, read_at) end
    end
  end

  test "a value that a person takes off the own values stays if the filter selects it", context do
    ingest(context.source, ["8.8.8.8"])
    put(context, :include, ["8.8.8.8", "9.9.9.9"])
    compute_all(:edit, @now)
    Repo.update_all(SourceReport, set: [expires_at: ~U[2099-01-01 00:00:00.000000Z]])
    Repo.update_all(Observable, set: [expires_at: ~U[2099-01-01 00:00:00.000000Z]])

    for entry <- Blocklists.get!(context.scope, "#{context.blocklist.id}").entries,
        do: Blocklists.delete_entry(context.scope, context.blocklist, "#{entry.id}")

    assert values(context) == ["8.8.8.8"]
  end

  describe "a computation is queued" do
    test "once for a new blocklist, however often it changes", context do
      assert waiting() == [context.blocklist.id]
      {:ok, _blocklist} = Blocklists.update(context.scope, context.blocklist, %{min_score: 10}, 0)
      put(context, :include, ["8.8.8.8"])
      assert waiting() == [context.blocklist.id]
      assert %{success: 1} = Oban.drain_queue(queue: :default)
      assert values(context) == ["8.8.8.8"]
    end

    test "after everything that can add a value", context do
      %{scope: scope, blocklist: blocklist, source: source} = context
      admin = %{scope | user: %{scope.user | role: :admin}}
      Req.Test.stub(HTTP, &Plug.Conn.send_resp(&1, 500, ""))
      feed = source_fixture(%{config: %{"url" => "https://8.8.8.8/list", "type" => "ipv4"}})
      ingest(source, ["8.8.8.8"])
      Intel.mark_false_positive(scope, observable("8.8.8.8"))
      put(context, :exclude, ["9.9.9.9"])
      [exclude] = Blocklists.get!(scope, "#{blocklist.id}").entries
      :ok = Allowlist.add(admin, extract(["8.8.4.4"]), "Ours")
      [allowed] = Allowlist.list_added()

      changes = [
        edit: fn -> Blocklists.update(scope, blocklist, %{min_score: 10}, 0) end,
        edit: fn -> Blocklists.delete_entry(scope, blocklist, "#{exclude.id}") end,
        false_positive: fn -> Intel.unmark_false_positive(scope, observable("8.8.8.8")) end,
        never_block: fn -> Allowlist.remove(admin, "#{allowed.id}") end,
        rescoring: fn -> Intel.rescore(@now) end,
        fetch: fn -> Sources.fetch(feed, @now) end
      ]

      causes =
        for {_cause, change} <- changes do
          Repo.delete_all(Oban.Job)
          Repo.update_all(Blocklist, set: [waiting: []])
          change.()
          assert waiting() == [blocklist.id]
          Repo.reload!(blocklist).waiting
        end

      assert causes == for({cause, _change} <- changes, do: [cause])
    end

    test "for a list with an expired value, unless a person put it there", context do
      ingest(context.source, ["8.8.8.8", "9.9.9.9"], %{expires_at: DateTime.add(@now, 1, :day)})
      put(context, :include, ["9.9.9.9"])
      compute_all(:fetch, @now)
      Repo.delete_all(Oban.Job)

      Versions.enqueue_expired(@now)
      assert waiting() == []

      later = DateTime.add(@now, 1, :day)
      Versions.enqueue_expired(later)
      assert waiting() == [context.blocklist.id]

      compute_all(:expiry, later)
      Repo.delete_all(Oban.Job)
      Versions.enqueue_expired(later)
      assert waiting() == []
      assert values(context) == ["9.9.9.9"]
    end

    test "for a list that was never computed", context do
      Repo.delete_all(Oban.Job)
      assert :ok = perform_job(ExpiryWorker, %{})
      assert waiting() == [context.blocklist.id]
    end
  end

  test "a withdrawn source's values leave when its job has scored them, and come back", context do
    admin = %{context.scope | user: %{context.scope.user | role: :admin}}
    ingest(context.source, ["8.8.8.8"])
    ingest(source_fixture(%{confidence: 90}), ["9.9.9.9"])
    compute_all(:fetch, @now)

    :ok = Sources.withdraw(admin, context.source.id, "Poisoned", @now)
    Intel.rescore_source(context.source.id, @now)
    assert values(context) == ["9.9.9.9"]

    :ok = Sources.restore(admin, context.source.id)
    Intel.rescore_source(context.source.id, @now)

    assert versions(context) == [
             {1, [:fetch], 2, 2, 0},
             {2, [:withdrawal], 1, 0, 1},
             {3, [:restoring], 2, 1, 0}
           ]
  end

  test "the entries that ship with a new release take values off", context do
    ingest(context.source, ["1.1.1.1", "9.0.0.7"])
    compute_all(:fetch, @now)
    Allowlist.install_presets()
    assert values(context) == ["9.0.0.7"]
  end
end
