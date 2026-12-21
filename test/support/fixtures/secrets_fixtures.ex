defmodule Busybody.SecretsFixtures do
  @moduledoc """
  A key ring in a file of its own, as in production, for the length of a test. The test module
  must not be async: the ring is global.
  """

  import ExUnit.Callbacks

  alias Busybody.Secrets

  def key_file_fixture(dir) do
    keys = Application.fetch_env!(:busybody, :secret_keys)
    Application.delete_env(:busybody, :secret_keys)
    Application.put_env(:busybody, :secret_key_file, Path.join(dir, "secret.keys"))
    Secrets.load!()

    on_exit(fn ->
      Application.put_env(:busybody, :secret_keys, keys)
      Application.delete_env(:busybody, :secret_key_file)
      Secrets.load!()
    end)

    Path.join(dir, "secret.keys")
  end

  @doc "Runs a release command without what it prints."
  def quietly(fun), do: fun |> ExUnit.CaptureIO.with_io() |> elem(0)
end
