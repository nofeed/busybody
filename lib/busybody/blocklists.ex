defmodule Busybody.Blocklists do
  @moduledoc "Lists of indicators that firewalls and other tools fetch from a URL."

  import Ecto.Query

  alias Busybody.Accounts.Scope
  alias Busybody.Allowlist
  alias Busybody.Audit
  alias Busybody.Blocklists.{Blocklist, Contents, Entry, Pull}
  alias Busybody.Intel
  alias Busybody.Intel.{Indicator, Observable}
  alias Busybody.Repo

  @max_user_agent 200

  @type row :: %{
          type: Indicator.type(),
          value: String.t(),
          score: 0..100 | nil,
          last_seen: DateTime.t() | nil,
          expires_at: DateTime.t() | nil
        }

  @doc "Lists the blocklists by name, each with its latest pull in `pulls`."
  @spec list(Scope.t()) :: [Blocklist.t()]
  def list(%Scope{} = scope) do
    latest = from p in Pull, distinct: p.blocklist_id, order_by: [desc: p.pulled_at]
    Repo.all(from b in owned(scope), order_by: b.name, preload: [pulls: ^latest])
  end

  @doc "Raises `Ecto.NoResultsError` when the organisation has no such blocklist."
  @spec get!(Scope.t(), String.t()) :: Blocklist.t()
  def get!(%Scope{} = scope, id) do
    pulls = from p in Pull, order_by: [desc: p.pulled_at]
    entries = from e in Entry, order_by: [e.type, e.value]
    scope |> owned() |> Repo.get!(id) |> Repo.preload(pulls: pulls, entries: entries)
  end

  defp owned(%Scope{user: user}),
    do: from(b in Blocklist, where: b.organization_id == ^user.organization_id)

  @spec change(Blocklist.t(), map()) :: Ecto.Changeset.t()
  def change(%Blocklist{} = blocklist, attrs \\ %{}), do: Blocklist.changeset(blocklist, attrs)

  @doc "Returns the token too. Only its hash is stored, so it cannot be read again."
  @spec create(Scope.t(), map()) ::
          {:ok, Blocklist.t(), token :: String.t()} | {:error, Ecto.Changeset.t()}
  def create(%Scope{user: user} = scope, attrs) do
    {token, hash} = new_token()

    %Blocklist{organization_id: user.organization_id, token_hash: hash}
    |> change(attrs)
    |> save(scope, "blocklist.create", &Repo.insert/1)
    |> with_token(token)
  end

  @spec update(Scope.t(), Blocklist.t(), map()) ::
          {:ok, Blocklist.t()} | {:error, Ecto.Changeset.t()}
  def update(%Scope{} = scope, %Blocklist{} = blocklist, attrs),
    do:
      blocklist
      |> change(attrs)
      |> save(scope, "blocklist.update", &Repo.update(&1, stale_error_field: :id))

  @doc "Replaces the token. The old one stops working at once."
  @spec rotate_token(Scope.t(), Blocklist.t()) ::
          {:ok, Blocklist.t(), token :: String.t()} | {:error, Ecto.Changeset.t()}
  def rotate_token(%Scope{} = scope, %Blocklist{} = blocklist) do
    {token, hash} = new_token()

    blocklist
    |> Ecto.Changeset.change(token_hash: hash)
    |> save(scope, "blocklist.rotate_token", &Repo.update(&1, stale_error_field: :id))
    |> with_token(token)
  end

  @spec delete(Scope.t(), Blocklist.t()) :: {:ok, Blocklist.t()} | {:error, Ecto.Changeset.t()}
  def delete(%Scope{} = scope, %Blocklist{} = blocklist) do
    blocklist
    |> Ecto.Changeset.change()
    |> save(scope, "blocklist.delete", &Repo.delete(&1, stale_error_field: :id))
  end

  defp save(changeset, scope, action, write) do
    Repo.transact(fn ->
      with {:ok, blocklist} <- write.(changeset) do
        Audit.log!(scope, action, blocklist.slug, changes(changeset))
        {:ok, blocklist}
      end
    end)
  end

  defp changes(changeset), do: Map.drop(changeset.changes, [:token_hash])

  defp with_token({:ok, blocklist}, token), do: {:ok, blocklist, token}
  defp with_token({:error, changeset}, _token), do: {:error, changeset}

  defp new_token do
    token = 32 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    {token, hash(token)}
  end

  defp hash(token), do: :crypto.hash(:sha256, token)

  @doc """
  Puts values on a blocklist, or keeps them off it, whatever its filter says.

  Refuses to include private and reserved addresses, because blocking them would break the network,
  and values on the allowlist.
  """
  @spec put_entries(Scope.t(), Blocklist.t(), :include | :exclude, [
          %{:type => Indicator.type(), :value => String.t(), optional(atom()) => term()}
        ]) ::
          :ok
          | {:error, {:not_public, value :: String.t()}}
          | {:error, {:allowlisted, value :: String.t(), name :: String.t()}}
  def put_entries(%Scope{} = scope, %Blocklist{} = blocklist, kind, values) do
    with :ok <- check_entries(kind, values), do: insert_entries(scope, blocklist, kind, values)
  end

  defp check_entries(:exclude, _values), do: :ok

  defp check_entries(:include, values) do
    Enum.find_value(values, :ok, fn %{type: type, value: value} ->
      case {Indicator.check_public(type, value), Allowlist.covering(type, value)} do
        {:ok, nil} -> nil
        {:ok, entry} -> {:error, {:allowlisted, value, entry.name}}
        {{:error, :not_public}, _} -> {:error, {:not_public, value}}
      end
    end)
  end

  defp insert_entries(scope, blocklist, kind, values) do
    now = DateTime.utc_now()

    rows =
      for %{type: type, value: value} <- values do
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
      Repo.transact(fn ->
        Repo.insert_all(Entry, rows,
          on_conflict: {:replace, [:kind, :updated_at]},
          conflict_target: [:blocklist_id, :type, :value]
        )

        details = %{values: Enum.map(rows, & &1.value)}
        Audit.log!(scope, "blocklist.#{kind}", blocklist.slug, details)
        {:ok, :ok}
      end)

    :ok
  end

  @doc "Removes a manual entry. One that is already gone is fine."
  @spec delete_entry(Scope.t(), Blocklist.t(), String.t()) :: :ok
  def delete_entry(%Scope{} = scope, %Blocklist{id: blocklist_id} = blocklist, id) do
    {:ok, :ok} =
      Repo.transact(fn ->
        deleted =
          from e in Entry, where: e.id == ^id and e.blocklist_id == ^blocklist_id, select: e

        with {1, [entry]} <- Repo.delete_all(deleted) do
          details = %{kind: entry.kind, value: entry.value}
          Audit.log!(scope, "blocklist.remove_entry", blocklist.slug, details)
        end

        {:ok, :ok}
      end)

    :ok
  end

  @spec count(Blocklist.t(), DateTime.t()) :: non_neg_integer()
  def count(%Blocklist{} = blocklist, now),
    do: blocklist |> Contents.query(now) |> Repo.aggregate(:count)

  @doc "The blocklists that an observable is on."
  @spec list_with(Scope.t(), Observable.t(), DateTime.t()) :: [Blocklist.t()]
  def list_with(%Scope{} = scope, %Observable{type: type, value: value}, now) do
    for blocklist <- list(scope),
        contents = Contents.query(blocklist, now),
        Repo.exists?(from e in contents, where: e.type == ^type and e.value == ^value),
        do: blocklist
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
  A digest of what a format shows, and when one of its rows last changed.

  Only the digest tells whether the list is still the same: a value that expires leaves no trace
  in the time.
  """
  @spec version(Blocklist.t(), :txt | :csv, DateTime.t()) ::
          %{digest: String.t(), changed_at: DateTime.t()}
  def version(%Blocklist{} = blocklist, format, now) do
    %{digest: digest, changed_at: changed_at} =
      blocklist |> Contents.query(now) |> select_version(format) |> Repo.one!()

    %{
      digest: digest,
      changed_at: Enum.max([blocklist.updated_at | List.wrap(changed_at)], DateTime)
    }
  end

  defp select_version(query, :txt) do
    from e in query,
      select: %{
        digest:
          fragment(
            "md5(coalesce(string_agg(?, E'\\n' ORDER BY ?, ?), ''))",
            e.value,
            e.type,
            e.value
          ),
        changed_at: max(e.updated_at)
      }
  end

  defp select_version(query, :csv) do
    from e in query,
      select: %{
        digest:
          fragment(
            "md5(coalesce(string_agg(concat_ws(',', ?, ?, ?, ?, ?), E'\\n' ORDER BY ?, ?), ''))",
            e.value,
            e.type,
            e.score,
            e.last_seen,
            e.expires_at,
            e.type,
            e.value
          ),
        changed_at: max(e.updated_at)
      }
  end

  @doc "Reads the rows from the database in batches, without holding the whole list in memory."
  @spec reduce_while(Blocklist.t(), DateTime.t(), acc, ([row()], acc -> {:cont | :halt, acc})) ::
          acc
        when acc: term()
  def reduce_while(%Blocklist{} = blocklist, now, acc, fun) do
    rows = from e in Contents.query(blocklist, now), order_by: [e.type, e.value]

    {:ok, acc} =
      Repo.transact(fn ->
        {:ok, rows |> Repo.stream() |> Stream.chunk_every(500) |> Enum.reduce_while(acc, fun)}
      end)

    acc
  end

  @doc "Remembers who fetched a blocklist, and when."
  @spec record_pull(Blocklist.t(), user_agent :: String.t(), ip :: String.t(), DateTime.t()) ::
          :ok
  def record_pull(%Blocklist{} = blocklist, user_agent, ip, now) do
    Repo.insert!(
      %Pull{
        blocklist_id: blocklist.id,
        user_agent: String.slice(user_agent, 0, @max_user_agent),
        ip: ip,
        pulled_at: now
      },
      on_conflict: {:replace, [:pulled_at]},
      conflict_target: [:blocklist_id, :user_agent, :ip]
    )

    :telemetry.execute([:busybody, :blocklist, :pull], %{count: 1}, %{blocklist: blocklist})
  end
end
