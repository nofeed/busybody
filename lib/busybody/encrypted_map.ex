defmodule Busybody.EncryptedMap do
  @moduledoc """
  A map encrypted in the database with the key in `BUSYBODY_ENCRYPTION_KEY`.

  Maps that this key cannot read load as empty, so a source asks for its key again instead of
  breaking every page that lists it. See `Busybody.Sources.reencrypt_secrets/1` to change the key.
  """

  use Ecto.Type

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

  @spec key() :: String.t()
  def key, do: Application.fetch_env!(:busybody, :encryption_key)
end
