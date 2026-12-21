defmodule Busybody.EncryptedMap do
  @moduledoc """
  A map encrypted in the database with the key in `BUSYBODY_ENCRYPTION_KEY`.

  Maps that this key cannot read load as empty, so a source asks for its key again instead of
  breaking every page that lists it. See `Busybody.Sources.reencrypt_secrets/1` to change the key.
  """

  use Ecto.Type

  import Ecto.Query

  alias Busybody.Repo

  @salt "encrypted map"

  @impl true
  def type, do: :binary

  @impl true
  def cast(%{} = map), do: {:ok, map}
  def cast(_value), do: :error

  @impl true
  def dump(%{} = map), do: {:ok, Plug.Crypto.encrypt(key(), @salt, map)}
  def dump(_value), do: :error

  @impl true
  def load(encrypted) when is_binary(encrypted) do
    case decrypt(encrypted, key()) do
      {:ok, map} -> {:ok, map}
      :error -> {:ok, %{}}
    end
  end

  @impl true
  def embed_as(_format), do: :dump

  @spec decrypt(binary(), key :: String.t()) :: {:ok, map()} | :error
  def decrypt(encrypted, key) do
    case Plug.Crypto.decrypt(key, @salt, encrypted, max_age: :infinity) do
      {:ok, %{} = map} -> {:ok, map}
      {:error, _reason} -> :error
    end
  end

  @doc """
  Encrypts `field` of every row of `schema` with the current key, where only `old_key` can read it.
  Run it in a transaction, which it leaves to roll back when neither key reads a row: the error
  names that row by its `label` field.
  """
  @spec reencrypt(module(), field :: atom(), label :: atom(), old_key :: String.t()) ::
          {:ok, changed :: non_neg_integer()} | {:error, {:unreadable, String.t()}}
  def reencrypt(schema, field, label, old_key) do
    encrypted =
      from r in schema,
        where: not is_nil(field(r, ^field)),
        lock: "FOR UPDATE",
        select: {r.id, field(r, ^label), type(field(r, ^field), :binary)}

    results = encrypted |> Repo.all() |> Enum.map(&reencrypt_row(schema, field, &1, old_key))
    changed = Enum.count(results, &(&1 == :changed))
    Enum.find(results, {:ok, changed}, &match?({:error, _}, &1))
  end

  defp reencrypt_row(schema, field, {id, label, encrypted}, old_key) do
    with :error <- decrypt(encrypted, key()),
         {:ok, map} <- decrypt(encrypted, old_key) do
      Repo.update_all(from(r in schema, where: r.id == ^id), set: [{field, map}])
      :changed
    else
      {:ok, _readable} -> :unchanged
      :error -> {:error, {:unreadable, label}}
    end
  end

  @spec key() :: String.t()
  def key, do: Application.fetch_env!(:busybody, :encryption_key)
end
