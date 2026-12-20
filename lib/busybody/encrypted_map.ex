defmodule Busybody.EncryptedMap do
  @moduledoc """
  A map encrypted in the database with a key derived from `SECRET_KEY_BASE`.

  Changing `SECRET_KEY_BASE` makes stored values unreadable. They then load as empty, so a source
  asks for its key again instead of breaking every page that lists it.
  """

  use Ecto.Type

  @salt "encrypted map"

  @impl true
  def type, do: :binary

  @impl true
  def cast(%{} = map), do: {:ok, map}
  def cast(_value), do: :error

  @impl true
  def dump(%{} = map), do: {:ok, Plug.Crypto.encrypt(secret(), @salt, map)}
  def dump(_value), do: :error

  @impl true
  def load(encrypted) when is_binary(encrypted) do
    case Plug.Crypto.decrypt(secret(), @salt, encrypted, max_age: :infinity) do
      {:ok, %{} = map} -> {:ok, map}
      {:error, _reason} -> {:ok, %{}}
    end
  end

  @impl true
  def embed_as(_format), do: :dump

  defp secret,
    do:
      :busybody
      |> Application.fetch_env!(BusybodyWeb.Endpoint)
      |> Keyword.fetch!(:secret_key_base)
end
