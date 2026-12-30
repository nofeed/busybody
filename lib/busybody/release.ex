defmodule Busybody.Release do
  @moduledoc """
  Commands for a release, run as `bin/busybody eval "Busybody.Release.migrate()"`.

  `migrate/0` runs before every start of a new version, and changes nothing the second time.

  To change the key of the secrets in the database:

  1. `rotate_key/0` puts a new key first and encrypts every secret with it. Servers that are
     running still write with the old key, which stays in the ring.
  2. Restart the servers.
  3. `retire_keys/0` encrypts again what they wrote meanwhile, and removes the old keys.

  `sign_in_link/1` and `reset_two_step/1` let in somebody who is locked out.
  """

  use BusybodyWeb, :verified_routes

  import Ecto.Query

  alias Busybody.Accounts
  alias Busybody.Accounts.User
  alias Busybody.{Allowlist, EncryptedMap, Repo, Secrets, Sources}
  alias Busybody.Sources.Source
  alias BusybodyWeb.DisconnectWorker

  @encrypted [{Source, :secrets}, {User, :two_step}]

  # Default privileges let the role that runs busybody change every table of the one that migrates.
  @protect """
  DO $$
  DECLARE app name;
  BEGIN
    FOR app IN
      SELECT DISTINCT grantee FROM information_schema.role_table_grants
      WHERE table_schema = current_schema
        AND table_name IN ('audit_events', 'schema_migrations', 'installed_presets')
        AND grantor = current_user AND grantee NOT IN (current_user, 'PUBLIC')
    LOOP
      EXECUTE format('REVOKE ALL ON audit_events, schema_migrations, installed_presets FROM %I', app);
      EXECUTE format('GRANT SELECT, INSERT ON audit_events TO %I', app);
      EXECUTE format('GRANT SELECT ON schema_migrations, installed_presets TO %I', app);
    END LOOP;
  END $$
  """

  @type unreadable :: {:unreadable, place :: String.t(), id :: integer()}

  @doc """
  Migrates the database, and installs the sources and allowlist that ship with busybody. If another
  role runs busybody, it may then only read and add audit events.
  """
  @spec migrate() :: :ok
  def migrate do
    with_repo(fn ->
      Ecto.Migrator.run(Repo, :up, all: true)
      Repo.query!(@protect)
      :ok = Sources.install_presets()
      :ok = Allowlist.install_presets()
    end)
  end

  @spec rotate_key() ::
          {:ok, %{key: String.t(), unreadable: [unreadable()]}} | {:set_env, String.t()}
  def rotate_key do
    with_repo(fn ->
      Secrets.load!()

      case Secrets.add_key(Date.utc_today()) do
        :ok ->
          result = %{key: Secrets.current_id(), unreadable: reencrypt_all()}
          IO.puts("Secrets are now under key #{result.key}. Restart, then run retire_keys().")
          Enum.each(result.unreadable, &print_unreadable/1)
          {:ok, result}

        {:set, text} ->
          IO.puts("Set BUSYBODY_SECRET_KEYS to this, restart, then run retire_keys():\n#{text}")
          {:set_env, text}
      end
    end)
  end

  @doc "Refuses, naming the row, while a secret cannot be read with the current key."
  @spec retire_keys() :: {:ok, String.t()} | {:set_env, String.t()} | {:error, unreadable()}
  def retire_keys do
    with_repo(fn ->
      Secrets.load!()

      with [] <- reencrypt_all(),
           :ok <- Secrets.retire_old() do
        IO.puts("Only key #{Secrets.current_id()} is left.")
        {:ok, Secrets.current_id()}
      else
        [unreadable | _] ->
          print_unreadable(unreadable)
          IO.puts("Enter it again, or clear it, and retry.")
          {:error, unreadable}

        {:set, text} ->
          IO.puts("Set BUSYBODY_SECRET_KEYS to this and restart:\n#{text}")
          {:set_env, text}
      end
    end)
  end

  @doc """
  Prints a link to sign in with, for an account that exists. It works once, for 15 minutes, and
  two-step sign-in is still asked for.
  """
  @spec sign_in_link(email :: String.t()) :: :ok | {:error, :not_found}
  def sign_in_link(email) do
    for_account(email, &Accounts.create_server_sign_in_token/1, fn token ->
      # The endpoint, which knows its address, doesn't run in a command.
      address = struct!(URI, Application.fetch_env!(:busybody, BusybodyWeb.Endpoint)[:url])

      "Sign in as #{email} within 15 minutes. The link works once:\n" <>
        url(address, ~p"/users/log-in/#{token}")
    end)
  end

  @doc "Turns off two-step sign-in for an account. Signs them out."
  @spec reset_two_step(email :: String.t()) :: :ok | {:error, :not_found}
  def reset_two_step(email) do
    for_account(email, &reset_and_disconnect/1, fn _job ->
      "Two-step sign-in is off for #{email}, and they are signed out. " <>
        "If they have no password, sign_in_link gives them a way in."
    end)
  end

  defp reset_and_disconnect(email) do
    Repo.transact(fn ->
      with {:ok, sessions} <- Accounts.reset_two_step_from_server(email),
           # Oban doesn't run in a command, but the server's finds the job in the table.
           do: sessions |> DisconnectWorker.for_sessions() |> Repo.insert()
    end)
  end

  defp for_account(email, change, message) do
    with_repo(fn ->
      # Reading an account decrypts its two-step secret.
      Secrets.load!()

      case change.(email) do
        {:ok, result} ->
          IO.puts(message.(result))

        {:error, :not_found} = error ->
          IO.puts("No account has the address #{email}.")
          error
      end
    end)
  end

  defp print_unreadable({:unreadable, place, id}), do: IO.puts("No key reads #{place} #{id}.")

  defp with_repo(fun) do
    Application.load(:busybody)
    {:ok, result, _apps} = Ecto.Migrator.with_repo(Repo, fn _repo -> fun.() end)
    result
  end

  # Every secret under an older key is encrypted with the current one. Returns the ones no key reads.
  defp reencrypt_all do
    {:ok, unreadable} =
      Repo.transact(fn -> {:ok, Enum.flat_map(@encrypted, fn {s, f} -> reencrypt(s, f) end)} end)

    unreadable
  end

  defp reencrypt(schema, field) do
    aad = EncryptedMap.aad(schema, field)
    current = {:ok, Secrets.current_id()}

    rows =
      Repo.all(
        from r in schema,
          where: not is_nil(field(r, ^field)),
          order_by: r.id,
          lock: "FOR UPDATE",
          select: {r.id, type(field(r, ^field), :binary)}
      )

    for {id, encrypted} <- rows, Secrets.key_id(encrypted) != current, reduce: [] do
      unreadable ->
        case EncryptedMap.decrypt(encrypted, aad) do
          {:ok, map} ->
            Repo.update_all(from(r in schema, where: r.id == ^id), set: [{field, map}])
            unreadable

          :error ->
            unreadable ++ [{:unreadable, aad, id}]
        end
    end
  end
end
