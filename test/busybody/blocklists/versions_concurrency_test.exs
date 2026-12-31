defmodule Busybody.Blocklists.VersionsConcurrencyTest do
  # Not async: the transactions are real ones, on connections of their own, and commit.
  use ExUnit.Case, async: false

  import Busybody.SourcesFixtures
  import Ecto.Query

  alias Busybody.Blocklists.{Blocklist, Row, Versions}
  alias Busybody.{Intel, Repo}
  alias Busybody.Intel.{FalsePositive, Observable}
  alias Busybody.Sources.Source
  alias Ecto.Adapters.SQL.Sandbox

  @now ~U[2026-12-26 12:00:00.000000Z]

  setup do
    on_exit(fn ->
      Sandbox.unboxed_run(Repo, fn ->
        Enum.each([Blocklist, Observable, Source], &Repo.delete_all/1)
      end)
    end)

    Sandbox.unboxed_run(Repo, fn ->
      Repo.insert!(%Blocklist{name: "Firewall", slug: "firewall", token_hash: "none"})
      entries = for n <- 1..2, do: %{type: :ipv4, value: "8.8.8.#{n}", raw: %{}}
      Intel.ingest(source_fixture(%{confidence: 90}), entries, @now)
      %{observable: Repo.get_by!(Observable, value: "8.8.8.1")}
    end)
  end

  # As a click does it, but for the audit event, which would stay in the database for ever.
  defp remove(observable) do
    Repo.transact(fn ->
      Repo.insert!(%FalsePositive{observable_id: observable.id})
      {:ok, Versions.remove_refused(:false_positive, [observable])}
    end)
  end

  # `second` starts when `first` has done its work, and before that is committed.
  defp overlap(first, second) do
    test = self()

    holder = Task.async(fn -> Sandbox.unboxed_run(Repo, fn -> hold(first, test) end) end)
    assert_receive :worked, 5_000
    waiter = Task.async(fn -> Sandbox.unboxed_run(Repo, second) end)
    assert Task.yield(waiter, 200) == nil
    send(holder.pid, :commit)
    Task.await_many([holder, waiter])

    Sandbox.unboxed_run(Repo, fn ->
      Repo.all(from r in Row, where: is_nil(r.removed), select: r.value)
    end)
  end

  defp hold(work, test) do
    Repo.transact(fn ->
      work.()
      send(test, :worked)
      assert_receive :commit, 5_000
      {:ok, :committed}
    end)
  end

  test "a value removed just before a computation is not on its list", context do
    remove = fn -> remove(context.observable) end
    compute = fn -> Versions.compute(:fetch, @now) end
    assert overlap(remove, compute) == ["8.8.8.2"]
  end

  test "a value removed during a computation leaves its list", context do
    remove = fn -> remove(context.observable) end
    compute = fn -> Versions.compute(:fetch, @now) end
    assert overlap(compute, remove) == ["8.8.8.2"]
  end
end
