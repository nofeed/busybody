defmodule Busybody.Sources do
  @moduledoc "The feeds that are read, and the record of every fetch."

  import Ecto.Query

  alias Busybody.EncryptedMap
  alias Busybody.Intel
  alias Busybody.Repo
  alias Busybody.Sources.{Connector, FetchRun, FetchWorker, Source, TooLargeError}

  require Logger

  # Free lists, with the terms that allow this use:
  #
  # - Spamhaus DROP: "free for any use", with credit to The Spamhaus Project, and not fetched more
  #   than once a day. https://www.spamhaus.org/blocklists/do-not-route-or-peer/
  # - Feodo Tracker: CC0. https://abuse.ch/terms-of-use/
  # - IPsum: public domain (Unlicense), updated daily. Level 3 holds addresses found on at least
  #   three of the lists it combines. https://github.com/stamparm/ipsum
  @presets [
    %{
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
    %{name: "ThreatFox", connector: "threatfox", provider: "abuse.ch", confidence: 75},
    %{name: "URLhaus", connector: "urlhaus", provider: "abuse.ch", confidence: 80},
    %{name: "MalwareBazaar", connector: "malware_bazaar", provider: "abuse.ch", confidence: 90}
  ]

  @first_retry_minutes 5
  @max_retry_minutes 1_440

  @doc "Adds the sources that ship with busybody. Ones that are already there stay as they are."
  @spec install_presets() :: :ok
  def install_presets do
    for preset <- @presets do
      interval = Connector.module(preset.connector).default_interval()

      %Source{interval_minutes: interval}
      |> Map.merge(preset)
      |> Repo.insert!(on_conflict: :nothing, conflict_target: [:name])
    end

    :ok
  end

  @doc """
  Encrypts the secrets of every source with the current key, after that replaced `old_key`.

  Changes nothing when neither key can read one of them.
  """
  @spec reencrypt_secrets(old_key :: String.t()) ::
          {:ok, changed :: non_neg_integer()} | {:error, {:unreadable, source_name :: String.t()}}
  def reencrypt_secrets(old_key) do
    encrypted =
      from s in Source,
        where: not is_nil(s.secrets),
        lock: "FOR UPDATE",
        select: {s.id, s.name, type(s.secrets, :binary)}

    Repo.transact(fn ->
      results = encrypted |> Repo.all() |> Enum.map(&reencrypt(&1, old_key))
      changed = Enum.count(results, &(&1 == :changed))
      Enum.find(results, {:ok, changed}, &match?({:error, _}, &1))
    end)
  end

  defp reencrypt({id, name, encrypted}, old_key) do
    with :error <- EncryptedMap.decrypt(encrypted, EncryptedMap.key()),
         {:ok, secrets} <- EncryptedMap.decrypt(encrypted, old_key) do
      Repo.update_all(from(s in Source, where: s.id == ^id), set: [secrets: secrets])
      :changed
    else
      {:ok, _readable} -> :unchanged
      :error -> {:error, {:unreadable, name}}
    end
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

  @spec enqueue_fetch(Source.t()) :: {:ok, Oban.Job.t()} | {:error, term()}
  def enqueue_fetch(%Source{id: id}), do: %{source_id: id} |> FetchWorker.new() |> Oban.insert()

  @doc "Fetches a source and stores what it reports. A failure is recorded on the run."
  @spec fetch(Source.t(), DateTime.t()) :: FetchRun.t()
  def fetch(%Source{} = source, now) do
    run = start_run(source, now)
    connector = Connector.module(source.connector)

    run = finish_run(source, run, fetch_and_store(source, connector, now))
    counts = Map.take(run, [:new, :updated, :unchanged, :rejected])
    :telemetry.execute([:busybody, :fetch, :stop], counts, %{source: source, status: run.status})
    run
  end

  # The next fetch is planned first, so a crash cannot make the scheduler start it every minute.
  defp start_run(source, now) do
    {:ok, run} =
      Repo.transact(fn ->
        # Jobs of a source never overlap, so a run still marked as running was cut short.
        Repo.update_all(
          from(r in FetchRun, where: r.source_id == ^source.id and r.status == :running),
          set: [status: :failed, finished_at: now, error: %{"reason" => "interrupted"}]
        )

        plan(source, next_fetch_at: DateTime.add(now, source.interval_minutes, :minute))
        {:ok, Repo.insert!(%FetchRun{source_id: source.id, status: :running, started_at: now})}
      end)

    run
  end

  # A list is stored while it downloads, so the connection can also fail here. What is already
  # stored stays: the next fetch reads the whole list again.
  defp fetch_and_store(source, connector, now) do
    with {:ok, records, cursor} <- connector.fetch(source, source.cursor, now),
         do: {:ok, store(source, connector, records, now), cursor}
  rescue
    error in [Finch.TransportError, Finch.HTTPError] ->
      {:error, {:unreachable, Exception.message(error)}}

    TooLargeError ->
      {:error, :too_large}
  end

  defp store(source, connector, records, now) do
    unknown = :counters.new(1, [])

    entries =
      Stream.flat_map(records, fn record ->
        with [] <- connector.to_reports(record) do
          :counters.add(unknown, 1, 1)
          []
        end
      end)

    counts = Intel.ingest(source, entries, now)
    unknown = :counters.get(unknown, 1)
    if unknown > 0, do: Logger.warning("#{source.name}: #{unknown} records of an unknown shape")
    Map.update!(counts, :rejected, &(&1 + unknown))
  end

  defp finish_run(source, run, {:ok, counts, cursor}) do
    plan(source, cursor: cursor, failures: 0)
    update_run(run, Map.put(counts, :status, :ok))
  end

  defp finish_run(source, run, {:error, reason}) do
    retry_at = DateTime.add(DateTime.utc_now(), retry_seconds(reason, source.failures))
    plan(source, next_fetch_at: retry_at, failures: source.failures + 1)
    update_run(run, %{status: status(reason), error: error(reason), retry_at: retry_at})
  end

  defp plan(%Source{id: id}, changes),
    do: Repo.update_all(from(s in Source, where: s.id == ^id), set: changes)

  defp update_run(run, changes) do
    changes = Map.put(changes, :finished_at, DateTime.utc_now())
    run |> Ecto.Changeset.change(changes) |> Repo.update!()
  end

  defp retry_seconds({:rate_limited, seconds}, _failures) when is_integer(seconds), do: seconds

  defp retry_seconds(_reason, failures),
    do: 60 * min(@first_retry_minutes * 2 ** min(failures, 10), @max_retry_minutes)

  defp status({:rate_limited, _seconds}), do: :rate_limited
  defp status(_reason), do: :failed

  defp error({:rate_limited, _seconds}), do: %{"reason" => "rate_limited"}
  defp error({reason, detail}), do: %{"reason" => Atom.to_string(reason), "detail" => detail}
  defp error(reason), do: %{"reason" => Atom.to_string(reason)}
end
