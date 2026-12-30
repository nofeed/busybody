defmodule Busybody.IntelConcurrencyTest do
  # Not async: the transactions are real ones, on connections of their own, and commit.
  use ExUnit.Case, async: false

  import Busybody.SourcesFixtures

  alias Busybody.{Intel, Repo}
  alias Busybody.Intel.Observable
  alias Busybody.Sources.Source
  alias Ecto.Adapters.SQL.Sandbox

  @now ~U[2026-12-26 12:00:00.000000Z]
  @files 800

  setup do
    on_exit(fn ->
      Sandbox.unboxed_run(Repo, fn ->
        Repo.delete_all(Observable)
        Repo.delete_all(Source)
      end)
    end)

    [first, second] =
      Sandbox.unboxed_run(Repo, fn ->
        sources = for _ <- 1..2, do: source_fixture()
        Intel.ingest(hd(sources), hashes([:md5, :sha256]), @now)
        sources
      end)

    %{first: first, second: second}
  end

  defp hashes(types) do
    for n <- 1..@files, type <- types do
      value = :crypto.hash(type, "file #{n}") |> Base.encode16(case: :lower)
      %{type: type, value: value, raw: %{}, sample: "file #{n}"}
    end
  end

  defp at_once(works) do
    works
    |> Enum.map(fn work -> Task.async(fn -> Sandbox.unboxed_run(Repo, work) end) end)
    |> Task.await_many(:infinity)
  end

  test "two sources send other hashes of the same files", context do
    for _round <- 1..5 do
      assert [%{unchanged: @files}, %{rejected: 0}] =
               at_once([
                 fn -> Intel.ingest(context.first, hashes([:md5]), @now) end,
                 fn -> Intel.ingest(context.second, hashes([:sha256]), @now) end
               ])
    end
  end

  test "a source sends hashes while everything is scored again", context do
    for _round <- 1..5 do
      assert [%{unchanged: @files}, :ok] =
               at_once([
                 fn -> Intel.ingest(context.first, hashes([:sha256]), @now) end,
                 fn -> Intel.rescore(@now) end
               ])
    end
  end

  test "scoring waits for its turn longer than one statement may take" do
    test = self()

    holder =
      Task.async(fn ->
        Sandbox.unboxed_run(Repo, fn ->
          Repo.transact(fn ->
            Repo.query!("SELECT pg_advisory_xact_lock(1, 1)")
            send(test, :locked)
            Process.sleep(300)
            {:ok, :released}
          end)
        end)
      end)

    assert_receive :locked

    assert {:ok, :ok} =
             Sandbox.unboxed_run(Repo, fn ->
               Repo.transact(fn ->
                 Repo.query!("SET LOCAL statement_timeout = '100ms'")
                 {:ok, Intel.rescore(@now)}
               end)
             end)

    assert Task.await(holder) == {:ok, :released}
  end
end
