defmodule Busybody.JobsTest do
  use Busybody.DataCase, async: false
  use Mimic

  import Busybody.SourcesFixtures
  import ExUnit.CaptureLog

  alias Busybody.{Attempts, Intel, Sources}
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

  test "nor does a crash of a fetch" do
    Req.Test.stub(HTTP, fn _conn -> crash() end)
    config = %{"url" => "https://lists.example/a.txt", "type" => "ipv4"}
    run(FetchWorker, :fetch, %{source_id: source_fixture(%{enabled: true, config: config}).id})
  end
end
