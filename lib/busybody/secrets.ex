defmodule Busybody.Secrets do
  @moduledoc """
  AES-256-GCM encryption with a ring of keys, for the secrets kept in the database.

  Each ciphertext names the key that made it:

      <<version::8, id_size::8, id::binary, iv::binary-12, tag::binary-16, data::binary>>

  The IV is 12 random bytes, new for every encryption. The additional data says where the value
  lives, such as `"sources.secrets"`, so a value copied to another column does not decrypt.

  The ring is text with one key on each line, `<id> <base64 of 32 bytes>`, the current key first.
  It comes from the `:secret_keys` config (`BUSYBODY_SECRET_KEYS` in production), or else from the
  file in `:secret_key_file`, which is created with one key on first boot. Without the ring, the
  secrets in a database backup cannot be read.
  """

  require Logger

  @version 1
  @key_size 32
  @iv_size 12
  @tag_size 16

  @type ring :: [{id :: String.t(), key :: binary()}, ...]

  @doc "Reads the ring, or creates the key file, before anything encrypts. Raises on a bad key."
  @spec load!() :: :ok
  def load! do
    {ring, origin} =
      case Application.fetch_env(:busybody, :secret_keys) do
        {:ok, text} ->
          {parse!(text), :config}

        :error ->
          path = Application.fetch_env!(:busybody, :secret_key_file)
          {read_or_create!(path), {:file, path}}
      end

    :persistent_term.put(__MODULE__, {ring, origin})
  end

  @spec encrypt(binary(), aad :: String.t()) :: binary()
  def encrypt(plaintext, aad) do
    [{id, key} | _older] = ring()
    iv = :crypto.strong_rand_bytes(@iv_size)

    {data, tag} =
      :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, plaintext, aad, @tag_size, true)

    <<@version, byte_size(id)::8, id::binary, iv::binary, tag::binary, data::binary>>
  end

  @doc "Fails on an unknown key, on any change to the ciphertext, and on other additional data."
  @spec decrypt(binary(), aad :: String.t()) :: {:ok, binary()} | :error
  def decrypt(
        <<@version, size::8, id::binary-size(size), iv::binary-size(@iv_size),
          tag::binary-size(@tag_size), data::binary>>,
        aad
      ) do
    with {^id, key} <- List.keyfind(ring(), id, 0),
         plaintext when is_binary(plaintext) <-
           :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, aad, tag, false) do
      {:ok, plaintext}
    else
      _unknown_or_forged -> :error
    end
  end

  def decrypt(_other, _aad), do: :error

  @spec key_id(binary()) :: {:ok, String.t()} | :error
  def key_id(<<@version, size::8, id::binary-size(size), _rest::binary>>), do: {:ok, id}
  def key_id(_other), do: :error

  @spec current_id() :: String.t()
  def current_id, do: ring() |> hd() |> elem(0)

  @doc """
  Puts a new key first, with an id from the date that no other key has, such as `2026-12-21.2`.
  With a key file, the file changes and the key is used at once. With `BUSYBODY_SECRET_KEYS`,
  nothing changes: the result is the new value to set.
  """
  @spec add_key(Date.t()) :: :ok | {:set, String.t()}
  def add_key(%Date{} = today) do
    ring = ring()
    day = Date.to_iso8601(today)

    taken =
      for {id, _key} <- ring,
          [^day, n] <- [String.split(id, ".")],
          {n, ""} <- [Integer.parse(n)],
          do: n

    replace([{"#{day}.#{Enum.max(taken, fn -> 0 end) + 1}", new_key()} | ring])
  end

  @doc "Keeps only the current key, as `add_key/1` keeps it."
  @spec retire_old() :: :ok | {:set, String.t()}
  def retire_old, do: replace([hd(ring())])

  defp replace(ring) do
    case origin() do
      {:file, path} ->
        save!(path, ring)
        :persistent_term.put(__MODULE__, {ring, {:file, path}})

      :config ->
        {:set, format(ring)}
    end
  end

  defp ring, do: :persistent_term.get(__MODULE__) |> elem(0)
  defp origin, do: :persistent_term.get(__MODULE__) |> elem(1)

  defp new_key, do: :crypto.strong_rand_bytes(@key_size)

  # The path comes from the server's config, never from a request.
  # sobelow_skip ["Traversal.FileModule"]
  defp read_or_create!(path) do
    case File.read(path) do
      {:ok, text} ->
        parse!(text)

      {:error, :enoent} ->
        ring = [{"#{Date.to_iso8601(Date.utc_today())}.1", new_key()}]
        File.mkdir_p!(Path.dirname(path))
        save!(path, ring)
        Logger.warning("Created the key file #{path}. Back it up apart from the database.")
        ring
    end
  end

  # A new file that only the owner reads, written to disk before it takes the old one's place.
  # sobelow_skip ["Traversal.FileModule"]
  defp save!(path, ring) do
    tmp = path <> ".tmp"
    _ = File.rm(tmp)
    {:ok, io} = :file.open(tmp, [:write, :exclusive, :binary, :raw])
    :ok = File.chmod(tmp, 0o600)
    :ok = :file.write(io, format(ring))
    :ok = :file.sync(io)
    :ok = :file.close(io)
    File.rename!(tmp, path)
  end

  defp format(ring),
    do: Enum.map_join(ring, "", fn {id, key} -> "#{id} #{Base.encode64(key)}\n" end)

  @spec parse!(String.t()) :: ring()
  defp parse!(text) do
    ring =
      for line <- String.split(text, ["\n", ","]),
          line = String.trim(line),
          line != "",
          do: parse_key!(line)

    cond do
      ring == [] ->
        raise ArgumentError, "no secret key"

      Enum.uniq_by(ring, &elem(&1, 0)) != ring ->
        raise ArgumentError, "two secret keys share an id"

      true ->
        ring
    end
  end

  defp parse_key!(line) do
    with [id, base64] when byte_size(id) in 1..255 <- String.split(line),
         {:ok, key} <- Base.decode64(base64) do
      if byte_size(key) != @key_size,
        do: raise(ArgumentError, "secret key #{id} has #{byte_size(key)} bytes, not 32")

      {id, key}
    else
      _malformed -> raise ArgumentError, "secret keys are lines of <id> <base64 of 32 bytes>"
    end
  end
end
