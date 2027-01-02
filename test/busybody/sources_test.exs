defmodule Busybody.SourcesTest do
  use Busybody.DataCase, async: false
  use Mimic
  use Oban.Testing, repo: Busybody.Repo

  import Busybody.AccountsFixtures, only: [user_fixture: 1, user_scope_fixture: 0]
  import Busybody.SecretsFixtures
  import Busybody.SourcesFixtures

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.Intel
  alias Busybody.Intel.{Observable, RescoreSourceWorker, RescoreWorker}
  alias Busybody.{Release, Secrets, Sources}
  alias Busybody.Sources.{FetchRun, FetchWorker, HTTP, Scheduler, Source}

  @now ~U[2026-12-20 04:00:00.000000Z]

  defp sample(name), do: File.read!("test/support/feeds/#{name}")

  defp respond(status \\ 200, body),
    do: Req.Test.stub(HTTP, &Plug.Conn.send_resp(&1, status, body))

  defp abuse_ch(connector, attrs \\ %{}),
    do: source_fixture(Map.merge(%{connector: connector, secrets: %{"auth_key" => "k"}}, attrs))

  defp list(type),
    do: source_fixture(%{config: %{"url" => "https://lists.example/a.txt", "type" => type}})

  defp observable(value), do: Repo.get_by!(Observable, value: value)

  describe "connectors, on samples of the real feeds" do
    test "ThreatFox" do
      respond(sample("threatfox.json"))
      assert %{status: :ok, new: 8, rejected: 0} = Sources.fetch(abuse_ch("threatfox"), @now)

      assert %{type: :ipv4, score: 80} = ip = observable("8.220.92.237")
      assert [report] = Repo.preload(ip, :source_reports).source_reports
      assert report.description == "Unknown malware botnet C2, port 443"
      assert "AntiFox" in report.labels
      assert report.last_seen == ~U[2026-12-20 03:54:11.000000Z]
      assert report.raw["id"] == "2111119"

      assert %{type: :domain, score: 100} = observable("lsdsbhax.enbank.net")
      assert %{type: :url} = observable("http://222.138.214.140:53621/i")
    end

    test "ThreatFox asks for the days since its last fetch" do
      test = self()

      Req.Test.stub(HTTP, fn conn ->
        assert Plug.Conn.get_req_header(conn, "auth-key") == ["k"]
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        send(test, {:days, JSON.decode!(body)["days"]})
        Plug.Conn.send_resp(conn, 200, sample("threatfox.json"))
      end)

      source = abuse_ch("threatfox")
      Sources.fetch(source, @now)
      assert_received {:days, 7}

      Sources.fetch(Sources.get(source.id), DateTime.add(@now, 15, :minute))
      assert_received {:days, 1}

      Sources.fetch(Sources.get(source.id), DateTime.add(@now, 50, :hour))
      assert_received {:days, 3}
    end

    test "URLhaus reports the URL and not its shared host" do
      respond(sample("urlhaus.json"))
      assert %{status: :ok, new: 3} = Sources.fetch(abuse_ch("urlhaus"), @now)

      assert observable("http://154.23.110.237:30116/.i").last_seen == @now
      assert DateTime.before?(observable("http://46.184.160.248:62857/.i").last_seen, @now)
      refute Repo.get_by(Observable, value: "raw.githubusercontent.com")
    end

    test "MalwareBazaar reports all three hashes of a sample" do
      respond(sample("malwarebazaar.json"))
      assert %{status: :ok, new: 6} = Sources.fetch(abuse_ch("malware_bazaar"), @now)
      [with_family, without] = JSON.decode!(sample("malwarebazaar.json"))["data"]

      assert [%{labels: ["Prometei" | _], description: "Prometei sample, elf"}] =
               Repo.preload(observable(with_family["md5_hash"]), :source_reports).source_reports

      assert [%{labels: ["sh"], description: "Malware sample, sh"}] =
               Repo.preload(observable(without["sha256_hash"]), :source_reports).source_reports
    end

    test "Spamhaus DROP, with comments on lines of their own and after values" do
      respond(sample("drop.txt"))
      assert %{status: :ok, new: 5, rejected: 0} = Sources.fetch(list("ipv4_cidr"), @now)
      assert %{type: :ipv4_cidr} = observable("1.10.16.0/20")
    end

    test "Feodo Tracker" do
      respond(sample("feodo.txt"))
      assert %{status: :ok, new: 5, rejected: 0} = Sources.fetch(list("ipv4"), @now)
    end
  end

  test "a list keeps lines that arrive in pieces, and a last line without an end" do
    Req.Test.stub(HTTP, fn conn ->
      conn = Plug.Conn.send_chunked(conn, 200)

      Enum.reduce(["8.8.", "8.8\r\n9.9.9.9\n1.1", ".1.1"], conn, fn piece, conn ->
        {:ok, conn} = Plug.Conn.chunk(conn, piece)
        conn
      end)
    end)

    assert %{new: 3, rejected: 0} = Sources.fetch(list("ipv4"), @now)
    for ip <- ["8.8.8.8", "9.9.9.9", "1.1.1.1"], do: assert(observable(ip))
  end

  describe "the comments above the first value of a list" do
    defp header(text) do
      source = list("ipv4")
      respond(text)
      Sources.fetch(source, @now)
      Sources.get(source.id).cursor
    end

    test "are kept, and those after it are not" do
      assert header(
               "; List 2026/12/18 - (c) 2026 Owner\r\n\n## Expires: soon\n8.8.8.8 ; a\n; EOF"
             ) ==
               %{"header" => ["List 2026/12/18 - (c) 2026 Owner", "Expires: soon"]}

      assert header("8.8.8.8\n; EOF\n") == %{"header" => []}
    end

    test "are cut, and dropped when PostgreSQL can't store them" do
      lines = ["caf\xE9", "nul\0", String.duplicate("é", 300)] ++ Enum.map(1..20, &"line #{&1}")
      %{"header" => header} = header(Enum.map_join(lines, "\n", &"# #{&1}") <> "\n8.8.8.8\n")

      assert header == [String.duplicate("é", 200) | Enum.map(1..9, &"line #{&1}")]
    end

    test "stay as they were when a later fetch breaks off" do
      source = list("ipv4")
      respond("; first\n8.8.8.8\n")
      Sources.fetch(source, @now)

      Req.Test.stub(HTTP, &Req.Test.transport_error(&1, :closed))
      assert %{status: :failed} = Sources.fetch(Sources.get(source.id), @now)
      assert Sources.get(source.id).cursor == %{"header" => ["first"]}
    end
  end

  test "a list of 20,000 addresses is stored" do
    respond(for a <- 0..79, b <- 1..250, do: "45.1.#{a}.#{b}\n")
    assert %{status: :ok, new: 20_000} = Sources.fetch(list("ipv4"), @now)
  end

  test "a list with a broken line keeps the others" do
    respond("8.8.8.8\n\xFF\xFE\n9.9.9.9 # caf\xE9\n")
    assert %{status: :ok, new: 2, rejected: 1} = Sources.fetch(list("ipv4"), @now)
  end

  test "records of an unknown shape are counted, and do not stop the rest" do
    body = JSON.decode!(sample("threatfox.json"))
    odd = [%{"ioc_type" => "telepathy"}, %{}]
    respond(JSON.encode!(%{body | "data" => odd ++ body["data"]}))

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert %{status: :ok, new: 8, rejected: 2} = Sources.fetch(abuse_ch("threatfox"), @now)
      end)

    assert log =~ "2 records of an unknown shape"
  end

  describe "withdrawing" do
    setup do
      %{scope: user_scope_fixture(), source: source_fixture(%{enabled: true})}
    end

    test "turns a source off until it is restored", %{scope: scope, source: source} do
      assert Sources.withdraw(scope, source.id, "Bad", @now) == :ok
      assert %{enabled: false, withdrawn_at: @now} = Sources.get(source.id)
      assert [%{status: :withdrawn, recalculating?: true}] = Sources.overview(scope, @now)

      assert Sources.enable(scope, source.id) == {:error, :withdrawn}
      assert Sources.run_now(scope, source.id) == {:error, :disabled}
      assert Sources.withdraw(scope, source.id, "Again", @now) == {:error, :changed}

      assert :ok = perform_job(RescoreSourceWorker, %{source_id: source.id})
      Repo.delete_all(Oban.Job)
      assert [%{recalculating?: false}] = Sources.overview(scope, @now)

      assert Sources.restore(scope, source.id) == :ok
      assert Sources.restore(scope, source.id) == {:error, :changed}
      assert %{enabled: false, withdrawn_at: nil} = Sources.get(source.id)
      assert Sources.enable(scope, source.id) == :ok
    end

    test "needs a reason that can be stored", %{scope: scope, source: source} do
      for reason <- ["", "  ", String.duplicate("x", 501), "a\0b"],
          do: assert(Sources.withdraw(scope, source.id, reason, @now) == {:error, :no_reason})

      assert %{enabled: true, withdrawn_at: nil} = Sources.get(source.id)
    end

    test "is refused to an analyst", %{source: source} do
      analyst = Scope.for_user(user_fixture(%{role: :analyst}))

      for change <- [
            &Sources.withdraw(&1, source.id, "Bad", @now),
            &Sources.restore(&1, source.id)
          ],
          do: assert_raise(FunctionClauseError, fn -> change.(analyst) end)
    end

    test "queues another job when one already runs, and one when it waits", context do
      %{scope: scope, source: source} = context
      Sources.withdraw(scope, source.id, "Bad", @now)
      Sources.restore(scope, source.id)
      assert [_waiting] = all_enqueued(worker: RescoreSourceWorker)

      Repo.update_all(Oban.Job, set: [state: "executing"])
      Sources.withdraw(scope, source.id, "Bad", @now)
      assert [_waiting] = all_enqueued(worker: RescoreSourceWorker)
      assert Repo.aggregate(Oban.Job, :count) == 2
    end

    test "during a fetch leaves nothing of it counting", %{scope: scope, source: source} do
      source |> Source.changeset(config("https://lists.example/a.txt")) |> Repo.update!()

      Req.Test.stub(HTTP, fn conn ->
        Sources.withdraw(scope, source.id, "Bad", @now)
        Plug.Conn.send_resp(conn, 200, "8.8.8.8")
      end)

      assert %{status: :ok, new: 1} = Sources.fetch(Sources.get(source.id), @now)
      assert %{score: 0} = observable("8.8.8.8")
      assert [%{values: 0}] = Sources.overview(scope, @now)
    end
  end

  describe "a whole list" do
    setup do
      %{
        source: source_fixture(%{whole_list: true, config: config("https://lists.example/a.txt")})
      }
    end

    defp config(url), do: %{"url" => url, "type" => "ipv4"}

    # Reads the list as it is after that many hours.
    defp read(source, hour, body, status \\ 200) do
      respond(status, body)
      Sources.fetch(Sources.get(source.id), DateTime.add(@now, hour, :hour))
    end

    test "loses a value that two full reads in a row don't have, until it comes back", %{
      source: source
    } do
      assert %{left: 0} = read(source, 0, "8.8.8.8\n9.9.9.9")
      assert %{left: 0} = read(source, 1, "9.9.9.9")
      assert %{score: 80} = observable("8.8.8.8")

      assert %{left: 1} = read(source, 2, "9.9.9.9")
      left_at = DateTime.add(@now, 2, :hour)
      gone = Repo.preload(observable("8.8.8.8"), :source_reports)
      assert %{score: 0, verdict: :unknown, expires_at: ^left_at} = gone
      assert [%{left_at: ^left_at, expires_at: ^left_at}] = gone.source_reports
      assert %{score: 80} = observable("9.9.9.9")

      assert %{left: 0} = read(source, 3, "8.8.8.8\n9.9.9.9")
      back = Repo.preload(observable("8.8.8.8"), :source_reports)
      assert %{score: 80, source_reports: [%{left_at: nil}]} = back
    end

    test "loses nothing to reads that failed, were empty or stored nothing", %{source: source} do
      read(source, 0, "8.8.8.8\n9.9.9.9")
      assert %{status: :failed, left: nil} = read(source, 1, "", 500)
      assert %{status: :ok, left: nil} = read(source, 2, "# nothing today")
      assert %{status: :ok, left: nil} = read(source, 3, "10.0.0.1")
      assert %{left: 0} = read(source, 4, "9.9.9.9")
      assert observable("8.8.8.8").score == 80
      assert %{left: 1} = read(source, 5, "9.9.9.9")
    end

    test "loses the values of its old address after two reads of the new one", %{source: source} do
      read(source, 0, "8.8.8.8")
      source |> Source.changeset(config("https://lists.example/b.txt")) |> Repo.update!()

      assert %{left: 0} = read(source, 1, "9.9.9.9")
      assert %{left: 1} = read(source, 2, "9.9.9.9")
    end

    test "does not count a read whose address changed meanwhile", %{source: source} do
      read(source, 0, "8.8.8.8\n9.9.9.9")
      read(source, 1, "9.9.9.9")

      Req.Test.stub(HTTP, fn conn ->
        source |> Source.changeset(config("https://lists.example/b.txt")) |> Repo.update!()
        Plug.Conn.send_resp(conn, 200, "9.9.9.9")
      end)

      assert %{status: :ok, left: nil} =
               Sources.fetch(Sources.get(source.id), DateTime.add(@now, 2, :hour))

      assert observable("8.8.8.8").score == 80
    end

    defp addresses(range), do: Enum.map_join(range, "\n", &"9.9.9.#{&1}")
    defp live(hour), do: Intel.count_live(DateTime.add(@now, hour, :hour))

    test "loses nothing while it has less than half of its values, but takes new ones", %{
      source: source
    } do
      assert %{left: 0, shrunk_to: nil} = read(source, 0, addresses(1..40))

      for hour <- 1..3 do
        assert %{status: :ok, new: new, left: nil, shrunk_from: from, shrunk_to: 19} =
                 read(source, hour, addresses(23..41))

        assert {new, from} == if(hour == 1, do: {1, 40}, else: {0, 41})
        assert live(hour) == 41
      end

      # Half is enough, and the last full read was the first one.
      assert %{left: 0, shrunk_to: nil} = read(source, 4, addresses(1..21))
      assert %{left: 20} = read(source, 5, addresses(1..21))
    end

    test "counts a value that a read repeats once", %{source: source} do
      read(source, 0, addresses(1..40))
      repeated = Enum.map_join(1..1_100, "\n", fn _ -> "9.9.9.1" end)
      assert %{shrunk_from: 40, shrunk_to: 1} = read(source, 1, repeated)
    end

    test "with fewer than 20 live values may lose most of them", %{source: source} do
      read(source, 0, addresses(1..19))
      assert %{left: 0, shrunk_to: nil} = read(source, 1, addresses(1..1))
      assert %{left: 18} = read(source, 2, addresses(1..1))

      other = source_fixture(%{whole_list: true, config: config("https://lists.example/o.txt")})
      read(other, 0, addresses(1..20))
      assert %{left: nil, shrunk_from: 20, shrunk_to: 9} = read(other, 1, addresses(1..9))
    end

    test "loses the others one read after an admin accepts the smaller list", %{source: source} do
      scope = user_scope_fixture()
      Sources.enable(scope, source.id)
      read(source, 0, addresses(1..40))
      %{id: first} = read(source, 1, addresses(1..10))
      %{id: second} = read(source, 2, addresses(1..10))

      assert Sources.accept_shrunk(scope, source.id, first) == {:error, :changed}
      assert Sources.accept_shrunk(scope, source.id, second) == :ok
      assert Sources.accept_shrunk(scope, source.id, second) == {:error, :changed}
      assert hd(Sources.recent_runs(scope, source)).left == 0
      assert live(2) == 40

      assert %{details: %{"from" => 40, "to" => 10}} =
               Repo.get_by!(Event, action: "source.accept_shrunk")

      # The accepted size is what the next read is measured against.
      assert %{left: nil, shrunk_from: 40, shrunk_to: 4} = read(source, 3, addresses(1..4))
      assert %{left: 30, shrunk_to: nil} = read(source, 4, addresses(1..9))
      assert live(4) == 10
      assert %{left: 1} = read(source, 5, addresses(1..9))
    end

    test "leaves the score that another source gives", %{source: source} do
      other = source_fixture(%{confidence: 40, config: config("https://lists.example/c.txt")})
      read(other, 0, "8.8.8.8")

      read(source, 0, "8.8.8.8\n9.9.9.9")
      read(source, 1, "9.9.9.9")
      assert %{left: 1} = read(source, 2, "9.9.9.9")
      assert observable("8.8.8.8").score == 40
    end

    test "is one only while it says so", %{source: source} do
      source
      |> Source.changeset(Map.put(source.config, "whole_list", "false"))
      |> Repo.update!()

      read(source, 0, "8.8.8.8\n9.9.9.9")
      read(source, 1, "9.9.9.9")
      assert %{left: nil} = read(source, 2, "9.9.9.9")
      assert observable("8.8.8.8").score == 80
    end

    test "is what list presets and new lists are, and no other kind can be" do
      Sources.install_presets()

      for source <- Repo.all(Source),
          do: assert(source.whole_list == (source.connector == "generic_list"))

      assert Sources.new("generic_list").whole_list

      refute "taxii"
             |> Sources.new()
             |> Source.changeset(%{"whole_list" => "true"})
             |> Ecto.Changeset.get_field(:whole_list)
    end
  end

  describe "failures" do
    test "a refused key" do
      respond(401, ~s({"error": "Unauthorized"}))
      source = abuse_ch("threatfox")
      run = Sources.fetch(source, @now)

      assert %{status: :failed, error: %{"reason" => "http_status", "detail" => 401}} = run
      assert run.finished_at
      assert %{failures: 1, next_fetch_at: next} = Sources.get(source.id)
      assert next == run.retry_at
    end

    test "no key" do
      source = abuse_ch("urlhaus", %{secrets: %{}})
      assert %{status: :failed, error: %{"reason" => "missing_key"}} = Sources.fetch(source, @now)
    end

    test "an answer that is not what the API documents" do
      for body <- ["<html>", ~s({"query_status": "illegal"}), ~s({"query_status": "ok"}), "[]"] do
        respond(body)
        run = Sources.fetch(abuse_ch("urlhaus"), @now)
        assert %{status: :failed, error: %{"reason" => "unexpected_response"}} = run
      end
    end

    test "no connection" do
      Req.Test.stub(HTTP, &Req.Test.transport_error(&1, :econnrefused))
      run = Sources.fetch(list("ipv4"), @now)
      assert %{status: :failed, error: %{"reason" => "unreachable"}} = run
    end

    test "a rate limit is retried when the server says so" do
      Req.Test.stub(HTTP, fn conn ->
        conn |> Plug.Conn.put_resp_header("retry-after", "120") |> Plug.Conn.send_resp(429, "")
      end)

      assert %{status: :rate_limited, retry_at: retry_at} = Sources.fetch(list("ipv4"), @now)
      assert_in_delta DateTime.diff(retry_at, DateTime.utc_now()), 120, 2
    end

    test "an unavailable server is retried when it says so" do
      Req.Test.stub(HTTP, fn conn ->
        conn |> Plug.Conn.put_resp_header("retry-after", "300") |> Plug.Conn.send_resp(503, "")
      end)

      assert %{status: :rate_limited, retry_at: retry_at} = Sources.fetch(list("ipv4"), @now)
      assert_in_delta DateTime.diff(retry_at, DateTime.utc_now()), 300, 2
    end

    test "waits longer after each failure, up to a day, and starts over after a success" do
      respond(500, "")
      source = list("ipv4")

      for {failures, minutes} <- [{0, 5}, {1, 10}, {3, 40}, {50, 1_440}] do
        run = Sources.fetch(%{source | failures: failures}, @now)
        assert_in_delta DateTime.diff(run.retry_at, DateTime.utc_now()), minutes * 60, 2
      end

      respond("8.8.8.8")
      assert %{status: :ok} = Sources.fetch(Sources.get(source.id), @now)
      assert %{failures: 0, next_fetch_at: next} = Sources.get(source.id)
      assert next == DateTime.add(@now, 60, :minute)
    end

    test "a run that crashes has failed, is tried again, and the crash goes on" do
      source = "ipv4" |> list() |> Ecto.Changeset.change(enabled: true) |> Repo.update!()
      Req.Test.stub(HTTP, fn _conn -> raise ArgumentError, "a bug" end)
      assert_raise ArgumentError, fn -> Sources.fetch(source, DateTime.utc_now()) end

      assert %{
               status: :failed,
               error: %{"reason" => "crashed", "detail" => "ArgumentError"},
               finished_at: %DateTime{}
             } =
               run = Repo.get_by!(FetchRun, source_id: source.id)

      assert %{failures: 1, next_fetch_at: next} = Sources.get(source.id)
      assert next == run.retry_at
      assert [%{status: {:failed, _error}}] = Sources.overview(user_scope_fixture(), @now)
    end

    test "so has one that exits" do
      source = list("ipv4")
      Req.Test.stub(HTTP, fn _conn -> exit(:noproc) end)
      assert catch_exit(Sources.fetch(source, @now)) == :noproc

      assert %{status: :failed, error: %{"reason" => "crashed", "detail" => "exit, noproc"}} =
               Repo.get_by!(FetchRun, source_id: source.id)
    end

    test "a run that was cut short is closed by the next one" do
      source = list("ipv4")
      cut = Repo.insert!(%FetchRun{source_id: source.id, status: :running, started_at: @now})
      respond("8.8.8.8")
      Sources.fetch(source, @now)
      assert %{status: :failed, error: %{"reason" => "interrupted"}} = Repo.reload!(cut)
    end
  end

  describe "schedule" do
    test "enqueues enabled sources that are due, once each" do
      past = DateTime.add(DateTime.utc_now(), -1, :minute)
      future = DateTime.add(DateTime.utc_now(), 1, :hour)
      never = source_fixture(%{enabled: true})
      due = source_fixture(%{enabled: true, next_fetch_at: past})
      source_fixture(%{enabled: true, next_fetch_at: future})
      source_fixture(%{enabled: false})

      assert :ok = perform_job(Scheduler, %{})
      assert :ok = perform_job(Scheduler, %{})

      ids = for job <- all_enqueued(worker: FetchWorker), do: job.args["source_id"]
      assert Enum.sort(ids) == Enum.sort([never.id, due.id])
    end

    test "a fetch cut off by a restart is rescued, and the source is fetched again" do
      source = source_fixture(%{enabled: true})
      assert :ok = perform_job(Scheduler, %{})
      [job] = all_enqueued(worker: FetchWorker)

      # The server stopped while the job ran, two hours ago.
      Repo.update_all(from(j in Oban.Job, where: j.id == ^job.id),
        set: [
          state: "executing",
          attempt: 1,
          attempted_at: DateTime.add(DateTime.utc_now(), -2, :hour)
        ]
      )

      assert {:ok, %{conflict?: true}} = Sources.enqueue_fetch(source)

      rescue_after =
        Application.fetch_env!(:busybody, Oban)[:lifeline][:rescue_after]
        |> Oban.Period.to_milliseconds()

      # A fetch that is still running is never rescued.
      assert FetchWorker.timeout(job) < rescue_after

      Oban.Engine.rescue_jobs(Oban.config(), Oban.Job, rescue_after: rescue_after)
      assert %{state: "discarded"} = Repo.get!(Oban.Job, job.id)
      assert {:ok, %{conflict?: false}} = Sources.enqueue_fetch(source)
    end

    test "after a restart during a fetch, the source is due and is fetched again" do
      later = DateTime.add(DateTime.utc_now(), 1, :day)
      source = source_fixture(%{enabled: true, next_fetch_at: later, failures: 2})
      other = source_fixture(%{enabled: true, next_fetch_at: later})
      cut = Repo.insert!(%FetchRun{source_id: source.id, status: :running, started_at: @now})

      [fetch, nightly, withdrawal] =
        for job <- [
              FetchWorker.new(%{source_id: source.id}),
              RescoreWorker.new(%{}),
              RescoreSourceWorker.new(%{source_id: source.id})
            ],
            do:
              job
              |> Ecto.Changeset.change(state: "executing", attempt: 1, attempted_at: @now)
              |> Repo.insert!()

      now = DateTime.utc_now()
      assert Sources.recover_interrupted(now) == :ok

      assert %{status: :failed, error: %{"reason" => "interrupted"}, finished_at: ^now} =
               Repo.reload!(cut)

      assert %{next_fetch_at: ^now, failures: 2} = Sources.get(source.id)
      assert %{next_fetch_at: ^later} = Sources.get(other.id)

      assert ["discarded", "discarded", "available"] =
               Enum.map([fetch, nightly, withdrawal], &Repo.reload!(&1).state)

      assert :ok = perform_job(Scheduler, %{})
      assert [%{args: %{"source_id" => id}}] = all_enqueued(worker: FetchWorker)
      assert id == source.id
      assert {:ok, %{conflict?: false}} = Oban.insert(RescoreWorker.new(%{}))
    end

    test "a source cut short twice in a row waits for its planned fetch, unless a run in between was good" do
      planned = DateTime.add(DateTime.utc_now(), 1, :day)
      source = source_fixture(%{enabled: true, next_fetch_at: planned})

      cut_at = fn minutes ->
        now = DateTime.add(@now, minutes, :minute)
        Repo.insert!(%FetchRun{source_id: source.id, status: :running, started_at: now})
        Repo.update_all(Source, set: [next_fetch_at: planned])
        assert Sources.recover_interrupted(now) == :ok
        Sources.get(source.id).next_fetch_at
      end

      assert cut_at.(0) == @now
      assert [planned, planned] == [cut_at.(1), cut_at.(2)]

      good_at = DateTime.add(@now, 3, :minute)
      Repo.insert!(%FetchRun{source_id: source.id, status: :ok, started_at: good_at})
      assert cut_at.(4) == DateTime.add(@now, 4, :minute)
    end

    test "a fetch queued before its source was disabled is cancelled without a request" do
      source = source_fixture(%{enabled: true})
      assert {:ok, job} = Sources.enqueue_fetch(source)
      assert :ok = Sources.disable(user_scope_fixture(), source.id)

      Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)
      assert {:cancel, :source_disabled} = perform_job(FetchWorker, job.args)
      refute Repo.exists?(from r in FetchRun, where: r.source_id == ^source.id)
    end

    test "the job fetches the source, and copes with one that is gone" do
      respond("8.8.8.8")
      source = Repo.update!(Ecto.Changeset.change(list("ipv4"), enabled: true))
      assert :ok = perform_job(FetchWorker, %{source_id: source.id})
      assert observable("8.8.8.8")
      assert {:cancel, :source_deleted} = perform_job(FetchWorker, %{source_id: 0})
    end
  end

  test "presets are installed once, and abuse.ch sources with terms start disabled" do
    Sources.install_presets()
    Sources.install_presets()

    assert Repo.aggregate(Source, :count) == 6

    assert Repo.all(
             from s in Source,
               where: s.enabled,
               order_by: s.name,
               select: s.name
           ) == ["Feodo Tracker", "IPsum", "Spamhaus DROP"]
  end

  test "installing the presets again changes and adds nothing, whatever happened to them" do
    Sources.install_presets()
    source = &Repo.get_by!(Source, name: &1)
    "Spamhaus DROP" |> source.() |> Ecto.Changeset.change(name: "DROP") |> Repo.update!()
    "Feodo Tracker" |> source.() |> Ecto.Changeset.change(enabled: false) |> Repo.update!()
    "IPsum" |> source.() |> Repo.delete!()
    all = fn -> Repo.all(from s in Source, order_by: s.id) end
    before = all.()

    Sources.install_presets()
    assert all.() == before
  end

  test "a preset that a later version adds is installed once, and one added by hand stays" do
    Sources.install_presets()
    Repo.delete_all(from s in Source, where: s.name == "IPsum")
    # As in a database of a version without it.
    Repo.delete_all(from p in "installed_presets", where: p.key == "ipsum")
    by_hand = source_fixture()

    Sources.install_presets()
    assert %{enabled: true} = ipsum = Repo.get_by!(Source, name: "IPsum")
    Repo.delete!(ipsum)

    Sources.install_presets()
    refute Repo.get_by(Source, name: "IPsum")
    assert Repo.reload!(by_hand) == by_hand
  end

  test "a preset whose name is taken is not added, and the log says so" do
    by_hand = source_fixture(%{name: "IPsum"})
    log = ExUnit.CaptureLog.capture_log(fn -> Sources.install_presets() end)
    assert log =~ "Default source IPsum not added: another source has this name"
    assert Repo.get_by!(Source, name: "IPsum") == Repo.reload!(by_hand)
    assert ExUnit.CaptureLog.capture_log(fn -> Sources.install_presets() end) == ""
  end

  test "secrets are encrypted in the database and hidden from inspect" do
    source = abuse_ch("threatfox", %{secrets: %{"auth_key" => "very secret"}})
    query = from s in "sources", where: s.id == ^source.id, select: s.secrets
    refute Repo.one!(query) =~ "very secret"
    assert Sources.get(source.id).secrets == %{"auth_key" => "very secret"}
    refute inspect(source) =~ "very secret"
  end

  describe "a source can only reach the internet" do
    defp fetch(url) do
      source = source_fixture(%{config: %{"url" => url, "type" => "ipv4"}})
      Sources.fetch(source, @now)
    end

    for url <- [
          "https://169.254.169.254/latest/meta-data/",
          "https://127.0.0.1/",
          "https://2130706433/",
          "https://0x7f.1/",
          "https://10.0.0.5:8443/list.txt",
          "https://user@192.168.1.1/",
          "https://[::1]/",
          "https://[::ffff:169.254.169.254]/",
          "https://[::ffff:127.0.0.1]/",
          "https://[::ffff:10.0.0.5]/",
          "https://[fd00::1]/",
          "https://[fd00:ec2::254]/",
          "https://[fe80::1]/",
          "https://localhost/",
          "https://metadata.example/",
          "https://METADATA.example/",
          "https://internal6.example/"
        ] do
      test "not #{url}" do
        Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)
        run = fetch(unquote(url))
        assert %{status: :failed, error: %{"reason" => "internal_address"}} = run
      end
    end

    test "through HTTPS" do
      for url <- ["http://lists.example/a.txt", "file:///etc/passwd", "lists.example", "https://"],
          do: assert(%{error: %{"reason" => "not_https"}} = fetch(url))
    end

    defp http_list(url, attrs \\ %{}) do
      config = %{"url" => url, "type" => "ipv4", "allow_http" => true}
      source_fixture(Map.put(attrs, :config, config))
    end

    test "or plain http for a list that allows it, still only at public addresses" do
      respond("9.9.9.9")
      assert %{status: :ok, new: 1} = Sources.fetch(http_list("http://lists.example/a"), @now)

      Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)

      for url <- ["http://127.0.0.1/", "http://metadata.example/", "http://internal6.example/"] do
        assert %{error: %{"reason" => "internal_address"}} = Sources.fetch(http_list(url), @now)
      end

      assert %{error: %{"reason" => "not_https"}} =
               Sources.fetch(http_list("ftp://lists.example/a"), @now)
    end

    test "and never when it allows plain http and has a secret" do
      Req.Test.stub(HTTP, fn _conn -> flunk("sent a request") end)

      for url <- ["http://lists.example/a", "https://lists.example/a"],
          secrets <- [%{"key" => "k"}, %{}] do
        assert %{error: %{"reason" => "http_with_secret"}} =
                 Sources.fetch(http_list(url, %{secrets: secrets}), @now)
      end
    end

    # A stub of Req sees no Host header, so this one connects to a real server. Only the verdict
    # on its loopback address is faked: the lookup, the pinning and the connection are real.
    test "a plain http request names the host, not the address it is pinned to" do
      test = self()

      server =
        start_supervised!(
          {Bandit,
           plug: fn conn, _options ->
             send(test, {:host, Plug.Conn.get_req_header(conn, "host")})
             Plug.Conn.send_resp(conn, 200, "9.9.9.9")
           end,
           ip: :loopback,
           port: 0,
           startup_log: false}
        )

      {:ok, {_address, port}} = ThousandIsland.listener_info(server)

      allow_loopback()
      connect()

      source = http_list("http://localhost:#{port}/a.txt")
      assert %{status: :ok, new: 1} = Sources.fetch(source, @now)
      assert_received {:host, [host]}
      assert host == "localhost:#{port}"
    end

    test "at the address that was checked, whatever DNS says next" do
      Req.Test.stub(HTTP, fn conn ->
        assert conn.host == "8.8.8.8"
        Plug.Conn.send_resp(conn, 200, "9.9.9.9")
      end)

      assert %{status: :ok, new: 1} = fetch("https://lists.example/a.txt")
    end

    test "without following redirects" do
      test = self()

      Req.Test.stub(HTTP, fn conn ->
        send(test, :request)

        conn
        |> Plug.Conn.put_resp_header("location", "https://169.254.169.254/")
        |> Plug.Conn.send_resp(302, "")
      end)

      assert %{error: %{"reason" => "http_status", "detail" => 302}} =
               fetch("https://lists.example/a.txt")

      assert_received :request
      refute_received :request
    end

    test "and a name that does not exist is a failure" do
      assert %{error: %{"reason" => "unreachable"}} = fetch("https://unknown.example/")
    end
  end

  test "a feed that does not end is cut off" do
    respond(String.duplicate("x", 50_000_001))

    for source <- [list("ipv4"), abuse_ch("urlhaus")] do
      assert %{status: :failed, error: %{"reason" => "too_large"}} = Sources.fetch(source, @now)
    end
  end

  describe "compressed feeds are refused, never unpacked:" do
    test "every request asks for a plain reply" do
      test = self()

      Req.Test.stub(HTTP, fn conn ->
        send(test, {:accepts, Plug.Conn.get_req_header(conn, "accept-encoding")})
        Plug.Conn.send_resp(conn, 200, "")
      end)

      for source <- [list("ipv4"), abuse_ch("urlhaus")] do
        Sources.fetch(source, @now)
        assert_received {:accepts, ["identity"]}
      end
    end

    test "a reply with any other Content-Encoding" do
      encoded = fn encoding ->
        Req.Test.stub(HTTP, fn conn ->
          conn
          |> Plug.Conn.put_resp_header("content-encoding", encoding)
          |> Plug.Conn.send_resp(200, "8.8.8.8")
        end)
      end

      for encoding <- ["gzip", "br", "identity, gzip"],
          source <- [list("ipv4"), abuse_ch("urlhaus")] do
        encoded.(encoding)

        assert %{status: :failed, new: 0, error: %{"reason" => "compressed_reply"}} =
                 Sources.fetch(source, @now)
      end

      encoded.("Identity")
      assert %{status: :ok, new: 1} = Sources.fetch(list("ipv4"), @now)
    end

    test "a list that is a compressed file, however it arrives" do
      {:ok, {_name, zip}} = :zip.create(~c"a.zip", [{~c"a.txt", "8.8.8.8\n"}], [:memory])
      gzip = :zlib.gzip("8.8.8.8\n")

      signatures = ["BZh91AY&SY", <<0xFD, "7zXZ", 0, 0>>, <<0x28, 0xB5, 0x2F, 0xFD, 4>>]

      for file <- [gzip, zip, "\r\n\n" <> gzip | Enum.map(signatures, &(&1 <> "\njunk\n"))],
          first <- 0..6 do
        <<start::binary-size(^first), rest::binary>> = file

        Req.Test.stub(HTTP, fn conn ->
          {:ok, conn} = conn |> Plug.Conn.send_chunked(200) |> Plug.Conn.chunk(start)
          {:ok, conn} = Plug.Conn.chunk(conn, rest)
          conn
        end)

        assert %{status: :failed, rejected: 0, error: %{"reason" => "compressed_file"}} =
                 Sources.fetch(list("ipv4"), @now)
      end
    end

    test "a list that is one endless line, of which nothing is logged or stored" do
      respond(String.duplicate("10.1.2.3 ", 1_000))

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert %{
                   status: :failed,
                   error: %{"reason" => "no_record_read"},
                   rejections: %{"of a line over 4,096 bytes" => 1}
                 } = run = Sources.fetch(list("ipv4"), @now)

          refute inspect(run) =~ "10.1.2"
        end)

      assert log =~ "1 records of a line over 4,096 bytes"
      refute log =~ "10.1.2"
    end

    test "a run that can read no record" do
      source = list("ipv4")
      respond("nope\nneither\n")

      assert %{
               status: :failed,
               error: %{"reason" => "no_record_read"},
               rejected: 2,
               rejections: %{"whose value is not valid" => 2}
             } = Sources.fetch(source, @now)

      assert %{failures: 1} = source = Sources.get(source.id)

      respond("# nothing today\n")
      assert %{status: :ok, rejected: 0} = Sources.fetch(source, @now)

      respond("8.8.8.8\n")
      assert %{status: :ok, new: 1} = Sources.fetch(source, @now)
      respond("8.8.8.8\nnope\n")
      assert %{status: :ok, unchanged: 1, rejected: 1} = Sources.fetch(source, @now)
    end

    test "but not a run that reads records and wants none" do
      for {type, value, reason} <- [
            {"ipv4", "10.0.0.1", "of an address that is not public"},
            {"ipv4_cidr", "45.1.2.3/20", "of a network written as one of its hosts"},
            {"ipv4_cidr", "45.0.0.0/8", "of a network too large for this source"}
          ] do
        source = list(type)
        respond("#{value}\nnope\n")

        assert %{status: :ok, new: 0, rejected: 2, retry_at: nil, rejections: rejections} =
                 Sources.fetch(source, @now)

        assert rejections == %{reason => 1, "whose value is not valid" => 1}
        assert %{failures: 0} = Sources.get(source.id)
      end
    end

    test "but a list may start with a name like a bzip2 file" do
      respond("BZhosting.example\n")
      assert %{status: :ok, new: 1} = Sources.fetch(list("domain"), @now)
    end

    test "but a list may mention the signature further on" do
      respond("8.8.8.8\nPK\x03\x04\n")
      assert %{status: :ok, new: 1, rejected: 1} = Sources.fetch(list("ipv4"), @now)
    end
  end

  describe "a new key" do
    @describetag :tmp_dir
    @describetag :capture_log
    setup %{tmp_dir: dir} do
      key_file_fixture(dir)
      %{source: abuse_ch("threatfox", %{secrets: %{"auth_key" => "k"}})}
    end

    test "encrypts every secret with it, and the old key can then go", %{source: source} do
      assert Sources.get(source.id).secrets == %{"auth_key" => "k"}
      old = Secrets.current_id()

      assert {:ok, %{key: new, unreadable: []}} = quietly(&Release.rotate_key/0)
      assert new != old
      [encrypted] = Repo.all(from s in "sources", where: s.id == ^source.id, select: s.secrets)
      assert {:ok, ^new} = Secrets.key_id(encrypted)
      assert Sources.get(source.id).secrets == %{"auth_key" => "k"}

      assert quietly(&Release.retire_keys/0) == {:ok, new}
      assert Sources.get(source.id).secrets == %{"auth_key" => "k"}
    end

    test "keeps the old key while a secret no key reads is left", %{source: source} do
      Repo.query!("UPDATE sources SET secrets = $1 WHERE id = $2", [<<1, 2, 3>>, source.id])

      assert {:ok, %{unreadable: [{:unreadable, "sources.secrets", id}]}} =
               quietly(&Release.rotate_key/0)

      assert id == source.id

      assert quietly(&Release.retire_keys/0) ==
               {:error, {:unreadable, "sources.secrets", source.id}}

      assert Sources.get(source.id).secrets == %{}
    end
  end
end
