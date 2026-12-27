defmodule Busybody.JobsTest do
  use Busybody.DataCase, async: false
  use Mimic

  import Busybody.SourcesFixtures
  import ExUnit.CaptureLog

  alias Busybody.{Allowlist, Attempts, Intel, PrivateTask, Sources}
  alias Busybody.Attempts.PruneWorker
  alias Busybody.Intel.RescoreWorker
  alias Busybody.Sources.{FetchWorker, HTTP, Scheduler}

  defp crash, do: raise(ArgumentError, "secret.example.com is not valid")

  defp run(worker, queue, args \\ %{}) do
    Oban.insert!(worker.new(args))
    log = capture_log(fn -> assert %{discard: 1} = Oban.drain_queue(queue: queue) end)

    assert log =~ "#{inspect(worker)} raised ArgumentError"
    refute log =~ "secret.example.com"

    assert [%Oban.Job{state: "discarded", errors: [%{"error" => error}]} = job] =
             Repo.all(Oban.Job)

    assert error =~ "ArgumentError"
    refute inspect(job, limit: :infinity, printable_limit: :infinity) =~ "secret.example.com"
  end

  test "a crash of any job names its worker and exception, never the message" do
    stub(Sources, :list_due, fn _now -> crash() end)
    stub(Intel, :rescore, fn _now -> crash() end)
    stub(Attempts, :prune, fn -> crash() end)

    for worker <- [Scheduler, RescoreWorker, PruneWorker] do
      run(worker, :default)
      Repo.delete_all(Oban.Job)
    end
  end

  test "a crash says where it was, without the arguments" do
    for {work, place} <- [
          {fn -> Allowlist.covering([Map.new(secret: 1)]) end,
           ~r"KeyError at .*Busybody\.Allowlist\.covering/1:\d+"},
          {fn -> Function.capture(Allowlist, :missing, 2).("secret", 1) end,
           ~r"UndefinedFunctionError at Busybody\.Allowlist\.missing/2$"}
        ] do
      log = capture_log(fn -> send(self(), PrivateTask.run_job(RescoreWorker, work)) end)
      assert_received {:error, text}
      assert text =~ place
      assert log =~ "RescoreWorker raised #{text}"
      refute log =~ "secret"
    end
  end

  test "an exit is a crash too, and its reason is not kept" do
    stub(Intel, :rescore, fn _now ->
      exit({:timeout, {GenServer, :call, [self(), "secret.example.com", 5000]}})
    end)

    Oban.insert!(RescoreWorker.new(%{}))
    log = capture_log(fn -> assert %{discard: 1} = Oban.drain_queue(queue: :default) end)
    assert log =~ "RescoreWorker raised exit, timeout"

    assert [%Oban.Job{errors: [%{"error" => error}]} = job] = Repo.all(Oban.Job)
    assert error =~ "exit, timeout"
    refute inspect({job, log}, limit: :infinity, printable_limit: :infinity) =~ "secret"
  end

  test "a job that is stopped from outside ends at once" do
    test = self()

    log =
      capture_log(fn ->
        {pid, ref} =
          spawn_monitor(fn ->
            PrivateTask.run_job(RescoreWorker, fn ->
              send(test, :started)
              Process.sleep(:infinity)
            end)
          end)

        assert_receive :started
        Process.exit(pid, :shutdown)
        assert_receive {:DOWN, ^ref, :process, ^pid, :shutdown}
      end)

    refute log =~ "raised"
  end

  test "nor does a crash of a fetch" do
    Req.Test.stub(HTTP, fn _conn -> crash() end)
    config = %{"url" => "https://lists.example/a.txt", "type" => "ipv4"}
    run(FetchWorker, :fetch, %{source_id: source_fixture(%{enabled: true, config: config}).id})
  end
end
