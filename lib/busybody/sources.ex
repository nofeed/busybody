defmodule Busybody.Sources do
  @moduledoc "The feeds that are read, and the record of every fetch."

  import Ecto.Query

  alias Busybody.Accounts.{Scope, User}
  alias Busybody.{Audit, Intel, PrivateTask, Repo, Storable}
  alias Busybody.Blocklists.Versions
  alias Busybody.Intel.{RescoreSourceWorker, SourceReport}
  alias Busybody.Sources.{Connector, FetchRun, FetchWorker, RefusedError, Source, TooLargeError}
  alias Busybody.Sources.Connectors.Taxii

  require Logger

  # Free lists, with the terms that allow this use, as read on 2026-12-24:
  #
  # - Spamhaus DROP: "free for any use", with credit to The Spamhaus Project, and not fetched more
  #   than once a day. https://www.spamhaus.org/blocklists/do-not-route-or-peer/
  # - Feodo Tracker: CC0. https://abuse.ch/terms-of-use/
  # - IPsum: public domain (Unlicense), updated daily. Level 3 holds addresses found on at least
  #   three of the lists it combines. https://github.com/stamparm/ipsum
  @presets [
    %{
      key: "spamhaus_drop",
      about: "lists networks run by criminals",
      name: "Spamhaus DROP",
      connector: "generic_list",
      config: %{"url" => "https://www.spamhaus.org/drop/drop.txt", "type" => "ipv4_cidr"},
      interval_minutes: 1_440,
      provider: "Spamhaus",
      # It lists whole networks that criminals control, some larger than any other feed may send.
      min_ipv4_prefix: 12,
      confidence: 90,
      enabled: true
    },
    %{
      key: "feodo_tracker",
      about: "lists servers that control botnets",
      name: "Feodo Tracker",
      connector: "generic_list",
      config: %{
        "url" => "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "type" => "ipv4"
      },
      interval_minutes: 60,
      provider: "abuse.ch",
      confidence: 90,
      enabled: true
    },
    %{
      key: "ipsum",
      about: "collects addresses found on at least three public blocklists",
      name: "IPsum",
      connector: "generic_list",
      config: %{
        "url" => "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        "type" => "ipv4"
      },
      interval_minutes: 1_440,
      confidence: 60,
      enabled: true
    },
    %{
      key: "threatfox",
      about: "collects traces of malware that researchers share",
      name: "ThreatFox",
      connector: "threatfox",
      provider: "abuse.ch",
      confidence: 75
    },
    %{
      key: "urlhaus",
      about: "lists URLs that spread malware",
      name: "URLhaus",
      connector: "urlhaus",
      provider: "abuse.ch",
      confidence: 80
    },
    %{
      key: "malware_bazaar",
      about: "collects samples of malware",
      name: "MalwareBazaar",
      connector: "malware_bazaar",
      provider: "abuse.ch",
      confidence: 90
    }
  ]

  # abuse.ch sources are presets: they are edited, for their Auth-Key, but not added again.
  @addable ["taxii", "generic_list"]

  @recent_runs 20
  @max_reason 500

  # A source with fewer live values may lose most of them at once.
  @min_guarded 20

  @first_retry_minutes 5
  @max_retry_minutes 1_440

  @doc """
  Adds the sources that ship with busybody, each only once: one that was renamed, changed or deleted
  since stays that way.
  """
  @spec install_presets() :: :ok
  def install_presets do
    {:ok, :ok} =
      Repo.transact(fn ->
        keys = for preset <- @presets, do: %{key: preset.key}

        {_count, new} =
          Repo.insert_all("installed_presets", keys, on_conflict: :nothing, returning: [:key])

        for preset <- @presets, %{key: preset.key} in new, do: install(preset)
        {:ok, :ok}
      end)

    :ok
  end

  defp install(preset) do
    preset.connector
    |> new()
    |> Map.merge(Map.drop(preset, [:key, :about]))
    |> Repo.insert!(on_conflict: :nothing, conflict_target: [:name])
    |> warn_if_name_taken()
  end

  @doc "A source of this kind, with its defaults, that is not saved yet."
  @spec new(String.t()) :: Source.t()
  def new(connector) do
    %Source{
      connector: connector,
      interval_minutes: Connector.module(connector).default_interval(),
      whole_list: Connector.whole_list?(connector)
    }
  end

  defp warn_if_name_taken(%Source{id: nil, name: name}),
    do: Logger.warning("Default source #{name} not added: another source has this name")

  defp warn_if_name_taken(%Source{}), do: :ok

  @doc """
  What a default source holds, such as "lists URLs that spread malware". Nil for any other, also for
  a default one that has another address now.
  """
  @spec about(Source.t()) :: String.t() | nil
  def about(%Source{connector: connector, config: config}) do
    Enum.find_value(@presets, fn preset ->
      if preset.connector == connector and preset[:config]["url"] == config["url"],
        do: preset.about
    end)
  end

  @spec get(integer()) :: Source.t() | nil
  def get(id), do: Repo.get(Source, id)

  @spec list_due(DateTime.t()) :: [Source.t()]
  def list_due(now) do
    Repo.all(
      from s in Source,
        where: s.enabled and (is_nil(s.next_fetch_at) or s.next_fetch_at <= ^now)
    )
  end

  @typedoc """
  What the Sources page says about a source. A secret that no key reads loads as an empty map
  (see `Busybody.EncryptedMap`), so the source needs its key again.
  """
  @type status ::
          :withdrawn
          | :needs_key
          | :disabled
          | :not_run
          | :running
          | :working
          | :empty
          | {:shrunk, run :: FetchRun.t()}
          | {:nothing_stored, rejections :: %{String.t() => pos_integer()}}
          | :needs_auth_key
          | :needs_credentials
          | {:rate_limited, until :: DateTime.t()}
          | {:failed, error :: map()}

  @doc """
  Every source by name, with its last run, how many values it reports now, and how many new ones its
  runs found since midnight UTC. `recalculating?` is whether scores still follow a withdrawal or
  its undoing.
  """
  @spec overview(Scope.t(), DateTime.t()) :: [
          %{
            source: Source.t(),
            last_run: FetchRun.t() | nil,
            status: status(),
            values: non_neg_integer(),
            new_today: non_neg_integer(),
            recalculating?: boolean()
          }
        ]
  def overview(%Scope{user: %User{role: :admin}}, now) do
    midnight = DateTime.new!(DateTime.to_date(now), ~T[00:00:00])

    last_runs =
      FetchRun
      |> last_of_each_source()
      |> Repo.all()
      |> Map.new(&{&1.source_id, &1})

    new_today =
      from(r in FetchRun,
        where: r.started_at >= ^midnight,
        group_by: r.source_id,
        select: {r.source_id, sum(r.new)}
      )
      |> Repo.all()
      |> Map.new()

    values =
      from(r in SourceReport.live(now),
        group_by: r.source_id,
        select: {r.source_id, count()}
      )
      |> Repo.all()
      |> Map.new()

    recalculating = recalculating()

    for source <- Repo.all(from s in Source, order_by: s.name) do
      run = last_runs[source.id]

      %{
        source: source,
        last_run: run,
        status: status(source, run),
        values: Map.get(values, source.id, 0),
        new_today: Map.get(new_today, source.id, 0),
        recalculating?: source.id in recalculating
      }
    end
  end

  defp recalculating do
    Repo.all(
      from j in Oban.Job,
        where: j.worker == ^inspect(RescoreSourceWorker),
        where: j.state in ^Enum.map(Oban.Job.unique_states(:incomplete), &to_string/1),
        select: type(j.args["source_id"], :integer)
    )
  end

  defp status(%Source{withdrawn_at: %DateTime{}}, _run), do: :withdrawn
  defp status(%Source{secrets: secrets}, _run) when secrets == %{}, do: :needs_key
  defp status(%Source{enabled: false}, _run), do: :disabled
  defp status(_source, nil), do: :not_run
  defp status(_source, %FetchRun{status: :running}), do: :running

  defp status(source, %FetchRun{status: :ok} = run) do
    cond do
      FetchRun.all_rejected?(run) -> {:nothing_stored, run.rejections}
      source.whole_list and FetchRun.empty?(run) -> :empty
      source.whole_list and run.shrunk_to != nil and run.left == nil -> {:shrunk, run}
      true -> :working
    end
  end

  defp status(_source, %FetchRun{status: :rate_limited, retry_at: at}), do: {:rate_limited, at}

  defp status(source, %FetchRun{status: :failed, error: %{"reason" => "missing_key"}}),
    do: if(source.connector == "taxii", do: :needs_credentials, else: :needs_auth_key)

  defp status(_source, %FetchRun{status: :failed, error: error}), do: {:failed, error}

  @doc "The last #{@recent_runs} runs of a source, newest first."
  @spec recent_runs(Scope.t(), Source.t()) :: [FetchRun.t()]
  def recent_runs(%Scope{user: %User{role: :admin}}, %Source{id: id}) do
    Repo.all(
      from r in FetchRun,
        where: r.source_id == ^id,
        order_by: [desc: r.started_at, desc: r.id],
        limit: @recent_runs
    )
  end

  @doc "The connectors of the sources an admin can add."
  @spec addable() :: [String.t()]
  def addable, do: @addable

  @doc "Adds a source, turned off. See `Busybody.Sources.Source.changeset/2` for `params`."
  @spec create(Scope.t(), String.t(), map()) :: {:ok, Source.t()} | {:error, Ecto.Changeset.t()}
  def create(%Scope{user: %User{role: :admin}} = scope, connector, params)
      when connector in @addable do
    Repo.transact(fn ->
      with {:ok, source} <-
             connector |> new() |> Source.changeset(params) |> Repo.insert() do
        Audit.log!(scope, "source.create", source.name, %{kind: connector})
        {:ok, source}
      end
    end)
  end

  @doc """
  Changes a source. It is read again here, so a form opened before another change can't write an
  old URL or collection back without clearing the cursor. A new feed saved over another one
  since is `:stale`.
  """
  @spec update(Scope.t(), integer(), map()) ::
          {:ok, Source.t()} | {:error, Ecto.Changeset.t() | :not_found | :stale}
  def update(%Scope{user: %User{role: :admin}} = scope, id, params) do
    Repo.transact(fn ->
      with %Source{} = source <- Repo.get(Source, id) || {:error, :not_found},
           changeset = Source.changeset(source, params),
           {:ok, source} <- Repo.update(changeset) do
        fields = changeset.changes |> Map.keys() |> Enum.sort()
        Audit.log!(scope, "source.update", source.name, %{fields: fields})
        {:ok, source}
      end
    end)
  rescue
    Ecto.StaleEntryError -> {:error, :stale}
  end

  @doc "Turns a source on. One with terms stays off until an admin accepts them, and a withdrawn one."
  @spec enable(Scope.t(), integer()) ::
          :ok | {:error, :not_found | :withdrawn | :terms_not_accepted}
  def enable(%Scope{user: %User{role: :admin}} = scope, id) do
    change_source(scope, id, "source.enable", fn source ->
      cond do
        source.withdrawn_at ->
          {:error, :withdrawn}

        source.terms_accepted_at || Connector.module(source.connector).terms() == nil ->
          Repo.update!(Ecto.Changeset.change(source, enabled: true))
          {:ok, %{}}

        true ->
          {:error, :terms_not_accepted}
      end
    end)
  end

  @spec disable(Scope.t(), integer()) :: :ok | {:error, :not_found}
  def disable(%Scope{user: %User{role: :admin}} = scope, id) do
    change_source(scope, id, "source.disable", fn source ->
      Repo.update!(Ecto.Changeset.change(source, enabled: false))
      {:ok, %{}}
    end)
  end

  @doc """
  Turns a source off and takes back everything it reported, until it is restored. Nothing is deleted.
  Blocklists drop at once what only this source reported. The scores follow in a job.
  """
  @spec withdraw(Scope.t(), integer(), reason :: String.t(), DateTime.t()) ::
          :ok | {:error, :not_found | :changed | :no_reason}
  def withdraw(%Scope{user: %User{role: :admin}} = scope, id, reason, now) do
    change_source(scope, id, "source.withdraw", fn source ->
      reason = String.trim(reason)

      cond do
        source.withdrawn_at ->
          {:error, :changed}

        String.length(reason) not in 1..@max_reason or Storable.check(reason) != :ok ->
          {:error, :no_reason}

        true ->
          withdrawn(source, now)
          reports = Repo.aggregate(from(r in SourceReport, where: r.source_id == ^id), :count)
          {:ok, %{reason: reason, reports: reports}}
      end
    end)
  end

  @doc "Makes everything count again that a withdrawn source reported. It stays off."
  @spec restore(Scope.t(), integer()) :: :ok | {:error, :not_found | :changed}
  def restore(%Scope{user: %User{role: :admin}} = scope, id) do
    change_source(scope, id, "source.restore", fn
      %Source{withdrawn_at: nil} ->
        {:error, :changed}

      source ->
        withdrawn(source, nil)
        {:ok, %{}}
    end)
  end

  defp withdrawn(source, at) do
    Repo.update!(Ecto.Changeset.change(source, enabled: false, withdrawn_at: at))
    Oban.insert!(RescoreSourceWorker.new(%{source_id: source.id}))
  end

  @doc "Records that an admin accepted the terms of a source, so it can be turned on."
  @spec accept_terms(Scope.t(), integer(), DateTime.t()) :: :ok | {:error, :not_found}
  def accept_terms(%Scope{user: %User{role: :admin}} = scope, id, now) do
    change_source(scope, id, "source.accept_terms", fn source ->
      Repo.update!(Ecto.Changeset.change(source, terms_accepted_at: now))
      {:ok, %{terms: Connector.module(source.connector).terms().url}}
    end)
  end

  @doc """
  Takes the last read of a source as a full one, although it had less than half of the values. What
  it didn't have stops counting when the next full read doesn't have it either. If `run_id` is
  no longer the last run, or the source is off, it is `:changed`.
  """
  @spec accept_shrunk(Scope.t(), integer(), integer()) ::
          :ok | {:error, :not_found | :changed}
  def accept_shrunk(%Scope{user: %User{role: :admin}} = scope, id, run_id) do
    change_source(scope, id, "source.accept_shrunk", fn source ->
      with [%FetchRun{id: ^run_id} = run | _] <- recent_runs(scope, source),
           {:shrunk, run} <- status(source, run) do
        Repo.update!(Ecto.Changeset.change(run, left: 0))
        {:ok, %{from: run.shrunk_from, to: run.shrunk_to}}
      else
        _other -> {:error, :changed}
      end
    end)
  end

  @doc "Queues a fetch of a source that is on, unless one is already queued or running."
  @spec run_now(Scope.t(), integer()) :: :ok | {:error, :not_found | :disabled | :already_queued}
  def run_now(%Scope{user: %User{role: :admin}} = scope, id) do
    change_source(scope, id, "source.run_now", fn
      %Source{enabled: false} ->
        {:error, :disabled}

      source ->
        case enqueue_fetch(source) do
          {:ok, %Oban.Job{conflict?: false}} -> {:ok, %{}}
          {:ok, %Oban.Job{conflict?: true}} -> {:error, :already_queued}
        end
    end)
  end

  # The source is read again under a lock, so a page that shows an old state changes the current one.
  defp change_source(scope, id, action, change) do
    result =
      Repo.transact(fn ->
        with %Source{} = source <-
               Repo.one(from s in Source, where: s.id == ^id, lock: "FOR UPDATE"),
             {:ok, details} <- change.(source) do
          {:ok, Audit.log!(scope, action, source.name, details)}
        else
          nil -> {:error, :not_found}
          error -> error
        end
      end)

    with {:ok, _event} <- result, do: :ok
  end

  @spec enqueue_fetch(Source.t()) :: {:ok, Oban.Job.t()} | {:error, term()}
  def enqueue_fetch(%Source{id: id}), do: %{source_id: id} |> FetchWorker.new() |> Oban.insert()

  @doc """
  Fetches a source and stores what it reports. A failure is recorded on the run. So is an
  exception or exit that no feed should cause, which then goes on.
  """
  @spec fetch(Source.t(), DateTime.t()) :: FetchRun.t()
  def fetch(%Source{} = source, now) do
    run = start_run(source, now)
    connector = Connector.module(source.connector)

    run =
      try do
        live =
          now |> SourceReport.live() |> where(source_id: ^source.id) |> Repo.aggregate(:count)

        finish_run(source, run, live, fetch_and_store(source, connector, now))
      rescue
        error ->
          fail_run(source, run, {:crashed, PrivateTask.describe(error)}, %{})
          reraise error, __STACKTRACE__
      catch
        :exit, reason ->
          fail_run(source, run, {:crashed, PrivateTask.describe({:exit, reason})}, %{})
          :erlang.raise(:exit, reason, __STACKTRACE__)
      end

    counts = Map.take(run, [:new, :updated, :unchanged, :rejected, :without_stix_id, :skipped])
    :telemetry.execute([:busybody, :fetch, :stop], counts, %{source: source, status: run.status})
    run
  end

  # The next fetch is planned first, so a crash cannot make the scheduler start it every minute.
  defp start_run(source, now) do
    {:ok, run} =
      Repo.transact(fn ->
        # Jobs of a source never overlap, so a run still marked as running was cut short.
        interrupt(where(running(), source_id: ^source.id), now)

        plan(source, next_fetch_at: DateTime.add(now, source.interval_minutes, :minute))
        {:ok, Repo.insert!(%FetchRun{source_id: source.id, status: :running, started_at: now})}
      end)

    run
  end

  @doc """
  Picks up what a stop of the server cut short. A source whose fetch was running is due now, unless
  its fetch before was cut short too: that feed may be what stops the server.

  Only for the start, before Oban runs: busybody runs as one instance, so nothing is at work then.
  """
  @spec recover_interrupted(DateTime.t()) :: :ok
  def recover_interrupted(now) do
    stopped = from j in Oban.Job, where: j.state == "executing"
    again = where(stopped, [j], j.attempt < j.max_attempts)

    {:ok, _count} =
      Repo.transact(fn ->
        Repo.update_all(again, set: [state: "available"])
        Repo.update_all(stopped, set: [state: "discarded", discarded_at: now])
        cut = select(running(), [r], r.source_id)
        before = FetchRun |> where([r], r.status != :running) |> last_of_each_source()

        cut_before =
          from r in subquery(before),
            where: r.error["reason"] == "interrupted",
            select: r.source_id

        Repo.update_all(
          from(s in Source,
            where: s.id in subquery(cut) and s.id not in subquery(cut_before)
          ),
          set: [next_fetch_at: now]
        )

        {:ok, interrupt(running(), now)}
      end)

    :ok
  end

  defp last_of_each_source(runs),
    do: from(r in runs, distinct: r.source_id, order_by: [desc: r.started_at, desc: r.id])

  defp running, do: from(r in FetchRun, where: r.status == :running)

  defp interrupt(runs, now) do
    Repo.update_all(runs,
      set: [status: :failed, finished_at: now, error: %{"reason" => "interrupted"}]
    )
  end

  # A feed is stored while it downloads, so the connection can also fail here. What is already
  # stored stays, with the cursor that came with it.
  defp fetch_and_store(source, connector, now) do
    with false <- Source.http_with_secret?(source),
         {:ok, items} <- connector.fetch(source, source.cursor, now) do
      {:ok, store(source, connector, items, now)}
    else
      true -> {:error, :http_with_secret}
      {:error, reason} -> {:error, reason}
    end
  rescue
    error in [Finch.TransportError, Finch.HTTPError] ->
      {:error, {:unreachable, Exception.message(error)}}

    TooLargeError ->
      {:error, :too_large}

    error in RefusedError ->
      {:error, error.reason}

    error in Deniro.Error ->
      {:error, Taxii.reason(error)}
  end

  defp store(source, connector, items, now) do
    counts =
      items
      |> Stream.flat_map(fn
        {:record, record} -> reports(connector.to_reports(record))
        {:cursor, _cursor} = cursor -> [cursor]
        {:rejected, _reason, _type} = rejected -> [rejected]
      end)
      |> then(&Intel.ingest(source, &1, now))

    for {reason, count} <- counts.rejections,
        do: Logger.warning("#{source.name}: #{count} records #{reason}")

    counts
  end

  defp reports({:ok, entries}), do: entries
  defp reports({:ok, entries, object}), do: kept(object, [{:mapped, object} | entries])
  defp reports({:skip, reason, object}), do: kept(object, [{:skipped, reason, object}])
  defp reports({:error, reason}), do: [{:rejected, reason, nil}]

  defp kept(object, items) do
    case Storable.check(object) do
      :ok -> items
      {:error, reason} -> [{:rejected, reason, object["type"]}]
    end
  end

  defp finish_run(source, run, live, {:ok, counts}) do
    if FetchRun.all_rejected?(counts) and not Intel.any_readable?(counts.rejections) do
      fail_run(source, run, :no_record_read, counts)
    else
      changes = remove_left(source, run, live, counts)
      plan(source, failures: 0)
      update_run(run, counts |> Map.merge(changes) |> Map.put(:status, :ok))
    end
  end

  defp finish_run(source, run, _live, {:error, reason}), do: fail_run(source, run, reason, %{})

  # A value has left when two full reads in a row didn't have it. A read that stored nothing, that
  # began before the feed changed, or that lost most values, is not a full one. This runs before the
  # run is marked `ok`, so a crash halfway leaves the rest to the next full read.
  defp remove_left(source, run, live, counts) do
    previous = previous_full_read(source)

    with true <- counts.new + counts.updated + counts.unchanged > 0,
         true <- still_whole?(source),
         :enough <- compare(source, run, live, previous) do
      %{left: Intel.expire_left(source, previous && previous.started_at, run.started_at)}
    else
      false -> %{}
      {:shrunk, read} -> %{shrunk_from: live, shrunk_to: read}
    end
  end

  defp still_whole?(source) do
    Repo.exists?(
      from s in Source,
        where: s.id == ^source.id and s.feed_version == ^source.feed_version and s.whole_list
    )
  end

  defp compare(source, run, live, previous) do
    read =
      Repo.aggregate(
        from(r in SourceReport,
          where: r.source_id == ^source.id and r.updated_at == ^run.started_at
        ),
        :count
      )

    # After an accepted smaller list, the values that are about to leave still count.
    expected = (previous && previous.shrunk_to) || live
    if live >= @min_guarded and read * 2 < expected, do: {:shrunk, read}, else: :enough
  end

  defp previous_full_read(source) do
    Repo.one(
      from r in FetchRun,
        where: r.source_id == ^source.id and not is_nil(r.left),
        order_by: [desc: r.started_at, desc: r.id],
        limit: 1
    )
  end

  defp fail_run(source, run, reason, counts) do
    retry_at = DateTime.add(DateTime.utc_now(), retry_seconds(reason, source.failures))
    plan(source, next_fetch_at: retry_at, failures: source.failures + 1)
    failure = %{status: status(reason), error: error(reason), retry_at: retry_at}
    update_run(run, Map.merge(counts, failure))
  end

  defp plan(%Source{id: id}, changes),
    do: Repo.update_all(from(s in Source, where: s.id == ^id), set: changes)

  defp update_run(run, changes) do
    changes = Map.put(changes, :finished_at, DateTime.utc_now())
    run = run |> Ecto.Changeset.change(changes) |> Repo.update!()
    Versions.enqueue(:fetch)
    run
  end

  defp retry_seconds({:rate_limited, seconds}, _failures) when is_integer(seconds), do: seconds

  defp retry_seconds(_reason, failures),
    do: 60 * min(@first_retry_minutes * 2 ** min(failures, 10), @max_retry_minutes)

  defp status({:rate_limited, _seconds}), do: :rate_limited
  defp status(_reason), do: :failed

  @doc "How a run stores why it failed."
  @spec error(Connector.reason()) :: map()
  def error({:rate_limited, _seconds}), do: %{"reason" => "rate_limited"}
  def error({reason, detail}), do: %{"reason" => Atom.to_string(reason), "detail" => detail}
  def error(reason), do: %{"reason" => Atom.to_string(reason)}
end
