defmodule Busybody.EncryptedMap do
  @moduledoc """
  A map encrypted in the database with `Busybody.Secrets`, bound to its table and column.

  A map that no key reads loads as empty, with a warning, so a source asks for its key again
  instead of breaking every page that lists it. `Busybody.Release.rotate_key/0` changes the key.
  """

  use Ecto.ParameterizedType

  require Logger

  alias Busybody.Secrets

  @impl true
  # The schema is still compiling here, so the table is looked up when a value is used.
  def init(opts),
    do: %{schema: Keyword.fetch!(opts, :schema), field: Keyword.fetch!(opts, :field)}

  @impl true
  def type(_params), do: :binary

  @impl true
  def cast(nil, _params), do: {:ok, nil}
  def cast(%{} = map, _params), do: {:ok, map}
  def cast(_value, _params), do: :error

  @impl true
  def dump(nil, _dumper, _params), do: {:ok, nil}

  def dump(%{} = map, _dumper, %{schema: schema, field: field}),
    do: {:ok, Secrets.encrypt(:erlang.term_to_binary(map), aad(schema, field))}

  def dump(_value, _dumper, _params), do: :error

  @impl true
  def load(nil, _loader, _params), do: {:ok, nil}

  def load(encrypted, _loader, %{schema: schema, field: field}) when is_binary(encrypted) do
    aad = aad(schema, field)

    case decrypt(encrypted, aad) do
      {:ok, map} ->
        {:ok, map}

      :error ->
        Logger.warning("#{aad}: a value that no key reads#{under(encrypted)}")

        {:ok, %{}}
    end
  end

  @impl true
  def embed_as(_format, _params), do: :dump

  @impl true
  def equal?(a, b, _params), do: a == b

  defp under(encrypted) do
    case Secrets.key_id(encrypted) do
      {:ok, id} -> ", under key #{id}"
      :error -> ", in no format busybody knows"
    end
  end

  @doc "Where a value of `field` lives, as the additional data of its encryption."
  @spec aad(module(), atom()) :: String.t()
  def aad(schema, field), do: "#{schema.__schema__(:source)}.#{field}"

  @doc "Only data that the key authenticated is turned back into a term."
  @spec decrypt(binary(), String.t()) :: {:ok, map()} | :error
  def decrypt(encrypted, aad) do
    with {:ok, plaintext} <- Secrets.decrypt(encrypted, aad),
         %{} = map <- Plug.Crypto.non_executable_binary_to_term(plaintext, [:safe]) do
      {:ok, map}
    else
      _other -> :error
    end
  end
end
