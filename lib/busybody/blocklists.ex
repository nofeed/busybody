defmodule Busybody.Blocklists do
  @moduledoc "Lists of indicators that firewalls and other tools fetch from a URL."

  import Ecto.Query

  alias Busybody.Accounts.{Scope, User}
  alias Busybody.Allowlist
  alias Busybody.Audit
  alias Busybody.Blocklists.{Blocklist, Contents, Entry, Pull, Versions}
  alias Busybody.Extractor
  alias Busybody.Intel
  alias Busybody.Intel.{Inet, Normalise, Observable}
  alias Busybody.Repo

  @max_user_agent 200
  @max_pulls 1000
  @pulls_kept_days 90
  # A slow client holds a database connection for as long as its download takes, up to this.
  @pull_timeout :timer.minutes(5)
  # The digest of an empty list, as PostgreSQL's md5('') gives it.
  @empty "d41d8cd98f00b204e9800998ecf8427e"

  @type row :: %{
          type: Normalise.type(),
          value: String.t(),
          score: 0..100 | nil,
          last_seen: DateTime.t() | nil,
          expires_at: DateTime.t() | nil
        }
  @type value :: %{:type => Normalise.type(), :value => String.t(), optional(atom()) => term()}
  @type refusal ::
          {:invalid | :not_public | :too_large, value :: String.t()}
          | {:allowlisted, value :: String.t(), name :: String.t()}
  @type version :: %{digest: String.t(), changed_at: DateTime.t()}

  @doc "Lists the blocklists by name, each with its latest pull in `pulls`."
  @spec list(Scope.t()) :: [Blocklist.t()]
  def list(%Scope{}) do
    latest = from p in Pull, distinct: p.blocklist_id, order_by: [desc: p.pulled_at]
    Repo.all(from b in Blocklist, order_by: b.name, preload: [pulls: ^latest])
  end

  @doc """
  The blocklist with its entries and its newest 1,000 pulls. Raises `Ecto.NoResultsError` when there
  is no such blocklist.
  """
  @spec get!(Scope.t(), String.t()) :: Blocklist.t()
  def get!(%Scope{}, id) do
    pulls = from p in Pull, order_by: [desc: p.pulled_at], limit: @max_pulls
    entries = from e in Entry, order_by: [e.type, e.value]
    Blocklist |> Repo.get!(id) |> Repo.preload(pulls: pulls, entries: entries)
  end

  @spec change(Blocklist.t(), map()) :: Ecto.Changeset.t()
  def change(%Blocklist{} = blocklist, attrs \\ %{}), do: Blocklist.changeset(blocklist, attrs)

  @doc "Returns the token too. Only its hash is stored, so it cannot be read again."
  @spec create(Scope.t(), map()) ::
          {:ok, Blocklist.t(), token :: String.t()} | {:error, Ecto.Changeset.t()}
  def create(%Scope{} = scope, attrs) do
    {token, hash} = new_token()

    %Blocklist{token_hash: hash}
    |> change(attrs)
    |> save(scope, "blocklist.create", &computed(Repo.insert(&1)))
    |> with_token(token)
  end

  @doc "Makes a blocklist of `values` and nothing else, or none when one of them is refused."
  @spec create_with(Scope.t(), name :: String.t(), [value(), ...]) ::
          {:ok, Blocklist.t(), token :: String.t()} | {:error, Ecto.Changeset.t() | refusal()}
  def create_with(%Scope{} = scope, name, values) do
    attrs = %{name: name, slug: Blocklist.slug(name), types: [], verdicts: []}

    result =
      Versions.transact(fn ->
        with {:ok, blocklist, token} <- create(scope, attrs),
             :ok <- put_entries(scope, blocklist, :include, values),
             do: {:ok, {blocklist, token}}
      end)

    with {:ok, {blocklist, token}} <- result, do: {:ok, blocklist, token}
  end

  @spec update(Scope.t(), Blocklist.t(), map()) ::
          {:ok, Blocklist.t()} | {:error, Ecto.Changeset.t()}
  def update(%Scope{} = scope, %Blocklist{} = blocklist, attrs),
    do:
      blocklist
      |> change(attrs)
      |> save(scope, "blocklist.update", &computed(Repo.update(&1, stale_error_field: :id)))

  @doc "Replaces the token. The old one stops working at once."
  @spec rotate_token(Scope.t(), Blocklist.t()) ::
          {:ok, Blocklist.t(), token :: String.t()} | {:error, Ecto.Changeset.t()}
  def rotate_token(%Scope{user: %User{role: :admin}} = scope, %Blocklist{} = blocklist) do
    {token, hash} = new_token()

    blocklist
    |> Ecto.Changeset.change(token_hash: hash)
    |> save(scope, "blocklist.rotate_token", &Repo.update(&1, stale_error_field: :id))
    |> with_token(token)
  end

  @spec delete(Scope.t(), Blocklist.t()) :: {:ok, Blocklist.t()} | {:error, Ecto.Changeset.t()}
  def delete(%Scope{user: %User{role: :admin}} = scope, %Blocklist{} = blocklist) do
    blocklist
    |> Ecto.Changeset.change()
    |> save(scope, "blocklist.delete", &Repo.delete(&1, stale_error_field: :id))
  end

  defp save(changeset, scope, action, write) do
    Versions.transact(fn ->
      with {:ok, blocklist} <- write.(changeset) do
        Audit.log!(scope, action, blocklist.slug, changes(changeset))
        {:ok, blocklist}
      end
    end)
  end

  defp computed(result) do
    with {:ok, %Blocklist{id: id}} <- result,
         do: Versions.enqueue(where(Blocklist, id: ^id), :edit)

    result
  end

  defp changes(changeset), do: Map.drop(changeset.changes, [:token_hash])

  defp with_token({:ok, blocklist}, token), do: {:ok, blocklist, token}
  defp with_token({:error, changeset}, _token), do: {:error, changeset}

  defp new_token do
    # The prefix lets secret scanners recognise a leaked token.
    token = "bb_feed_" <> (32 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false))
    {token, hash(token)}
  end

  defp hash(token), do: :crypto.hash(:sha256, token)

  @doc """
  Puts values on a blocklist, or keeps them off it, whatever its filter says.

  Refuses to include private and reserved addresses, because blocking them would break the network,
  networks larger than `Busybody.Intel.Normalise.min_prefixes/0`, and values on the allowlist. One
  refused value refuses them all.
  """
  @spec put_entries(Scope.t(), Blocklist.t(), :include | :exclude, [value()]) ::
          :ok
          | {:error, refusal()}
          | {:error, {:host_bits, pasted :: String.t(), network :: String.t()}}
  def put_entries(%Scope{} = scope, %Blocklist{} = blocklist, kind, values) do
    with :ok <- Extractor.check_host_bits(values),
         :ok <- check_entries(kind, values),
         do: insert_entries(scope, blocklist, kind, values)
  end

  defp check_entries(:include, values) do
    refusals = refusals(values)

    Enum.find_value(values, :ok, fn %{type: type, value: value} ->
      if refusal = refusals[{type, value}], do: {:error, refusal}
    end)
  end

  defp check_entries(:exclude, values) do
    Enum.find_value(values, :ok, fn %{type: type, value: value} ->
      if unsafe(type, value) == :invalid, do: {:error, {:invalid, value}}
    end)
  end

  @doc "The values that may not be included, and why."
  @spec refusals([value()]) :: %{{Normalise.type(), String.t()} => refusal()}
  def refusals(values) do
    unsafe =
      for %{type: type, value: value} <- values,
          reason = unsafe(type, value),
          into: %{},
          do: {{type, value}, {reason, value}}

    values
    |> Enum.reject(&is_map_key(unsafe, {&1.type, &1.value}))
    |> Allowlist.covering()
    |> Map.new(fn {{_type, value} = key, entry} -> {key, {:allowlisted, value, entry.name}} end)
    |> Map.merge(unsafe)
  end

  # A value that is not in the normal form would slip past the other checks: `::ffff:45.0.0.0/104`
  # is `45.0.0.0/8`.
  defp unsafe(type, value) do
    with {:ok, ^type, ^value, []} <- Normalise.normalise(type, value),
         :ok <- Normalise.check_size(type, value, Normalise.min_prefixes().ipv4) do
      nil
    else
      {:ok, ^type, ^value, _tags} -> :not_public
      {:error, :too_large} -> :too_large
      _other_form -> :invalid
    end
  end

  @doc "The includes that the blocklist does not serve, and why."
  @spec unserved(Blocklist.t(), DateTime.t()) ::
          %{{Normalise.type(), String.t()} => refusal() | {:false_positive, String.t()}}
  def unserved(%Blocklist{} = blocklist, now) do
    includes = for %{kind: :include} = entry <- blocklist.entries, do: entry
    contents = Contents.query(blocklist, now)

    served =
      from(c in contents,
        where: c.value in ^Enum.map(includes, & &1.value),
        select: {c.type, c.value}
      )
      |> Repo.all()
      |> MapSet.new()

    unserved = Enum.reject(includes, &({&1.type, &1.value} in served))
    refusals = refusals(unserved)

    for %{type: type, value: value} <- unserved, into: %{} do
      {{type, value}, Map.get(refusals, {type, value}, {:false_positive, value})}
    end
  end

  defp insert_entries(scope, blocklist, kind, values) do
    now = DateTime.utc_now()

    rows =
      for %{type: type, value: value} <- values, uniq: true do
        %{
          blocklist_id: blocklist.id,
          kind: kind,
          type: type,
          value: value,
          ip: Intel.ip(type, value),
          inserted_at: now,
          updated_at: now
        }
      end

    {:ok, :ok} =
      Versions.transact(fn ->
        Repo.insert_chunks(Entry, rows,
          on_conflict: {:replace, [:kind, :updated_at]},
          conflict_target: [:blocklist_id, :type, :value]
        )

        details = %{values: Enum.map(rows, & &1.value)}
        Audit.log!(scope, "blocklist.#{kind}", blocklist.slug, details)
        this = where(Blocklist, id: ^blocklist.id)
        if kind == :exclude, do: Versions.remove_refused(this, :edit, rows)
        {:ok, Versions.enqueue(this, :edit)}
      end)

    :ok
  end

  @doc "Removes a manual entry. One that is already gone is fine."
  @spec delete_entry(Scope.t(), Blocklist.t(), String.t()) :: :ok
  def delete_entry(%Scope{} = scope, %Blocklist{id: blocklist_id} = blocklist, id) do
    {:ok, :ok} =
      Versions.transact(fn ->
        deleted =
          from e in Entry, where: e.id == ^id and e.blocklist_id == ^blocklist_id, select: e

        with {1, [entry]} <- Repo.delete_all(deleted) do
          details = %{kind: entry.kind, value: entry.value}
          Audit.log!(scope, "blocklist.remove_entry", blocklist.slug, details)
          without_entry(blocklist, entry)
        end

        {:ok, :ok}
      end)

    :ok
  end

  defp without_entry(blocklist, %Entry{kind: :include} = entry),
    do: Versions.remove_unlisted(blocklist, entry, DateTime.utc_now())

  defp without_entry(blocklist, %Entry{kind: :exclude}),
    do: Versions.enqueue(where(Blocklist, id: ^blocklist.id), :edit)

  @spec count(Blocklist.t(), DateTime.t()) :: non_neg_integer()
  def count(%Blocklist{} = blocklist, now),
    do: blocklist |> Contents.query(now) |> Repo.aggregate(:count)

  @doc "The entries for the values, with their blocklists, by type and value."
  @spec entries_for([value()]) :: %{{Normalise.type(), String.t()} => [Entry.t()]}
  def entries_for(values) do
    Repo.all(
      from e in Entry,
        join:
          i in fragment(
            "SELECT * FROM unnest(?::text[], ?::text[]) AS item(type, value)",
            ^Enum.map(values, &Atom.to_string(&1.type)),
            ^Enum.map(values, & &1.value)
          ),
        on: e.type == i.type and e.value == i.value,
        join: b in assoc(e, :blocklist),
        order_by: b.name,
        preload: [blocklist: b]
    )
    |> Enum.group_by(&{&1.type, &1.value})
  end

  @doc "The blocklists that an observable is on."
  @spec list_with(Scope.t(), Observable.t(), DateTime.t()) :: [Blocklist.t()]
  def list_with(%Scope{} = scope, %Observable{type: type, value: value}, now) do
    for blocklist <- list(scope),
        contents = Contents.query(blocklist, now),
        Repo.exists?(from e in contents, where: e.type == ^type and e.value == ^value),
        do: blocklist
  end

  @doc "How many networks that contain the observable are on a blocklist."
  @spec count_networks_around(Scope.t(), Observable.t(), DateTime.t()) :: non_neg_integer()
  def count_networks_around(%Scope{}, %Observable{ip: nil}, _now), do: 0

  def count_networks_around(%Scope{} = scope, %Observable{ip: ip}, now) do
    scope
    |> list()
    |> Enum.flat_map(fn blocklist ->
      # The CASE keeps PostgreSQL from casting a domain.
      Repo.all(
        from e in Contents.query(blocklist, now),
          where:
            fragment(
              "CASE WHEN ? IN ('ipv4_cidr', 'ipv6_cidr') THEN ?::inet >> ? END",
              e.type,
              e.value,
              type(^ip, Inet)
            ),
          select: e.value
      )
    end)
    |> Enum.uniq()
    |> length()
  end

  @doc "Finds the blocklist a client may fetch. It does not say whether the slug or the token is wrong."
  @spec authenticate(slug :: String.t(), token :: String.t()) ::
          {:ok, Blocklist.t()} | {:error, :unauthorized}
  def authenticate(slug, token) do
    with %Blocklist{} = blocklist <- Repo.get_by(Blocklist, slug: slug),
         true <- Plug.Crypto.secure_compare(blocklist.token_hash, hash(token)) do
      {:ok, blocklist}
    else
      _ -> {:error, :unauthorized}
    end
  end

  @doc """
  Reads what a format of the blocklist shows, from one snapshot of the database, without holding
  the whole list in memory. `fun` gets `{:version, version}` first, then `{:rows, rows}` in
  batches, so the version always describes the rows that follow.

  Raises `DBConnection.ConnectionError` with the reason `:queue_timeout`, before `fun` is called,
  when other pulls keep every connection for too long.

  The version is a digest of the rows, and when one of them last changed. Only the digest tells
  whether the list is still the same: a value that expires leaves no trace in the time.
  """
  @spec reduce_while(
          Blocklist.t(),
          :txt | :csv,
          DateTime.t(),
          acc,
          ({:version, version()} | {:rows, [row()]}, acc -> {:cont | :halt, acc})
        ) :: acc
        when acc: term()
  def reduce_while(%Blocklist{} = blocklist, format, now, acc, fun) do
    query =
      with_cte(rows_and_version(format), "contents",
        as: ^Contents.query(blocklist, now),
        materialized: true
      )

    pool = Repo.put_dynamic_repo(Application.fetch_env!(:busybody, :pull_pool))

    try do
      {:ok, acc} =
        Repo.transact(
          fn ->
            Repo.put_time_limit("idle_in_transaction_session_timeout", @pull_timeout)

            events =
              query
              |> Repo.stream(timeout: @pull_timeout)
              |> Stream.chunk_every(500)
              |> Stream.transform(
                fn -> :first end,
                &events(blocklist, &1, &2),
                &last_events(blocklist, &1),
                fn _state -> :ok end
              )

            {:ok, Enum.reduce_while(events, acc, fun)}
          end,
          timeout: @pull_timeout
        )

      acc
    after
      Repo.put_dynamic_repo(pool)
    end
  end

  # In one statement, so that the version and the rows come from one snapshot.
  defp rows_and_version(format) do
    numbered =
      from e in {"contents", Observable},
        windows: [listed: [order_by: [e.type, e.value]]],
        select: %{position: over(row_number(), :listed), updated_at: e.updated_at},
        select_merge: ^%{line: line(format)}

    # In parts, because PostgreSQL would need 90 MB to join the lines of a long list in one string.
    parts =
      from n in subquery(numbered),
        group_by: fragment("? / 1000", n.position),
        select: %{
          part: fragment("? / 1000", n.position),
          digest: fragment("md5(string_agg(?, E'\\n' ORDER BY ?))", n.line, n.position),
          changed_at: max(n.updated_at)
        }

    version =
      from p in subquery(parts),
        select: %{
          digest: fragment("md5(string_agg(?, '' ORDER BY ?))", p.digest, p.part),
          changed_at: max(p.changed_at)
        }

    from e in {"contents", Observable},
      cross_join: v in subquery(version),
      order_by: [e.type, e.value],
      select:
        merge(
          map(e, [:type, :value, :score, :last_seen, :expires_at]),
          map(v, [:digest, :changed_at])
        )
  end

  defp line(:txt), do: dynamic([e], e.value)

  defp line(:csv) do
    dynamic(
      [e],
      fragment(
        "concat_ws(',', ?, ?, ?, ?, ?)",
        e.value,
        e.type,
        e.score,
        e.last_seen,
        e.expires_at
      )
    )
  end

  defp events(blocklist, [first | _] = rows, :first),
    do: {[{:version, version(blocklist, first.digest, first.changed_at)}, {:rows, rows}], :rest}

  defp events(_blocklist, rows, :rest), do: {[{:rows, rows}], :rest}

  defp last_events(blocklist, :first), do: {[{:version, version(blocklist, @empty, nil)}], :rest}
  defp last_events(_blocklist, :rest), do: {[], :rest}

  defp version(blocklist, digest, changed_at),
    do: %{
      digest: digest,
      changed_at: Enum.max([blocklist.updated_at | List.wrap(changed_at)], DateTime)
    }

  @doc "Remembers who fetched a blocklist, and when."
  @spec record_pull(Blocklist.t(), user_agent :: String.t(), ip :: String.t(), DateTime.t()) ::
          :ok
  def record_pull(%Blocklist{} = blocklist, user_agent, ip, now) do
    Repo.insert!(
      %Pull{
        blocklist_id: blocklist.id,
        user_agent: user_agent |> String.replace_invalid() |> String.slice(0, @max_user_agent),
        ip: ip,
        pulled_at: now
      },
      on_conflict: {:replace, [:pulled_at]},
      conflict_target: [:blocklist_id, :user_agent, :ip]
    )

    :telemetry.execute([:busybody, :blocklist, :pull], %{count: 1}, %{blocklist: blocklist})
  end

  @doc """
  Deletes the pulls older than 90 days, and all but the newest 1,000 of each blocklist. The latest
  pull of a blocklist stays, however old it is.
  """
  @spec prune_pulls(DateTime.t()) :: non_neg_integer()
  def prune_pulls(now) do
    since = DateTime.add(now, -@pulls_kept_days, :day)

    ranked =
      from p in Pull,
        windows: [newest: [partition_by: p.blocklist_id, order_by: [desc: p.pulled_at]]],
        select: %{id: p.id, position: over(row_number(), :newest)}

    {count, _} =
      Repo.delete_all(
        from p in Pull,
          join: r in subquery(ranked),
          on: r.id == p.id,
          where: r.position > @max_pulls or (r.position > 1 and p.pulled_at < ^since)
      )

    count
  end
end
