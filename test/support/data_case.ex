defmodule Busybody.DataCase do
  @moduledoc """
  This module defines the setup for tests requiring
  access to the application's data layer.

  You may define functions here to be used as helpers in
  your tests.

  Finally, if the test case interacts with the database,
  we enable the SQL sandbox, so changes done to the database
  are reverted at the end of every test. If you are using
  PostgreSQL, you can even run database tests asynchronously
  by setting `use Busybody.DataCase, async: true`, although
  this option is not recommended for other databases.
  """

  use ExUnit.CaseTemplate

  alias Ecto.Adapters.SQL.Sandbox

  using do
    quote do
      alias Busybody.Repo

      import Ecto
      import Ecto.Changeset
      import Ecto.Query
      import Busybody.DataCase
    end
  end

  setup tags do
    Busybody.DataCase.setup_sandbox(tags)
    :ok
  end

  @doc """
  Sets up the sandbox based on the test tags.
  """
  def setup_sandbox(tags) do
    pid = Sandbox.start_owner!(Busybody.Repo, shared: not tags[:async])
    on_exit(fn -> Sandbox.stop_owner(pid) end)
  end

  @doc "Blocklist pulls take their connections from `pool` until the test ends."
  def pull_from(pool) do
    before = Application.fetch_env!(:busybody, :pull_pool)
    on_exit(fn -> Application.put_env(:busybody, :pull_pool, before) end)
    Application.put_env(:busybody, :pull_pool, pool)
  end

  @doc "Runs `fun` in a transaction that is rolled back, so that each run of a property starts clean."
  def rolled_back(fun) do
    {:error, {:rolled_back, result}} =
      Busybody.Repo.transact(fn -> {:error, {:rolled_back, fun.()}} end)

    result
  end

  @doc """
  A helper that transforms changeset errors into a map of messages.

      assert {:error, changeset} = Accounts.create_user(%{password: "short"})
      assert "password is too short" in errors_on(changeset).password
      assert %{password: ["password is too short"]} = errors_on(changeset)

  """
  def errors_on(changeset) do
    Ecto.Changeset.traverse_errors(changeset, fn {message, opts} ->
      Regex.replace(~r"%{(\w+)}", message, fn _, key ->
        opts |> Keyword.get(String.to_existing_atom(key), key) |> to_string()
      end)
    end)
  end
end
