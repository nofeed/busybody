defmodule BusybodyWeb.ConnCase do
  @moduledoc """
  This module defines the test case to be used by
  tests that require setting up a connection.

  Such tests rely on `Phoenix.ConnTest` and also
  import other functionality to make it easier
  to build common data structures and query the data layer.

  Finally, if the test case interacts with the database,
  we enable the SQL sandbox, so changes done to the database
  are reverted at the end of every test. If you are using
  PostgreSQL, you can even run database tests asynchronously
  by setting `use BusybodyWeb.ConnCase, async: true`, although
  this option is not recommended for other databases.
  """

  use ExUnit.CaseTemplate

  alias Busybody.Accounts.Scope
  alias Busybody.Repo

  using do
    quote do
      # The default endpoint for testing
      @endpoint BusybodyWeb.Endpoint

      use BusybodyWeb, :verified_routes

      # Import conveniences for testing with connections
      import Plug.Conn
      import Phoenix.ConnTest
      import BusybodyWeb.ConnCase
    end
  end

  setup tags do
    Busybody.DataCase.setup_sandbox(tags)
    {:ok, conn: Phoenix.ConnTest.build_conn()}
  end

  @doc "Runs `fun` while PostgreSQL can't be reached."
  def without_database(fun) do
    sandbox = Repo.put_dynamic_repo(pool_without_connections())
    result = fun.()
    Repo.put_dynamic_repo(sandbox)
    result
  end

  @doc "Starts a pool that never has a connection to give."
  def pool_without_connections do
    ExUnit.Callbacks.start_supervised!(
      {Repo,
       name: nil, port: 1, pool: DBConnection.ConnectionPool, queue_target: 1, queue_interval: 1}
    )
  end

  @doc "Setup helper for a server without email, as in production. Not for async tests."
  def turn_email_off(_context) do
    before = Application.fetch_env!(:busybody, Busybody.Mailer)
    local = Application.fetch_env(:swoosh, :local)
    Application.put_env(:busybody, Busybody.Mailer, adapter: Swoosh.Adapters.Local)
    Application.put_env(:swoosh, :local, false)

    ExUnit.Callbacks.on_exit(fn ->
      Application.put_env(:busybody, Busybody.Mailer, before)

      case local do
        {:ok, value} -> Application.put_env(:swoosh, :local, value)
        :error -> Application.delete_env(:swoosh, :local)
      end
    end)
  end

  @doc """
  Setup helper that registers and logs in users.

      setup :register_and_log_in_user

  It stores an updated connection and a registered user in the
  test context.
  """
  def register_and_log_in_user(%{conn: conn} = context) do
    user = Busybody.AccountsFixtures.user_fixture()
    scope = Scope.for_user(user)

    opts =
      context
      |> Map.take([:token_authenticated_at])
      |> Enum.into([])

    %{conn: log_in_user(conn, user, opts), user: user, scope: scope}
  end

  @doc """
  Logs the given `user` into the `conn`.

  It returns an updated `conn`.
  """
  def log_in_user(conn, user, opts \\ []) do
    token = Busybody.Accounts.generate_user_session_token(user)

    maybe_set_token_authenticated_at(token, opts[:token_authenticated_at])

    conn
    |> Phoenix.ConnTest.init_test_session(%{})
    |> Plug.Conn.put_session(:user_token, token)
  end

  defp maybe_set_token_authenticated_at(_token, nil), do: nil

  defp maybe_set_token_authenticated_at(token, authenticated_at) do
    Busybody.AccountsFixtures.override_token_authenticated_at(token, authenticated_at)
  end
end
