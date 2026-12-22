defmodule Busybody.SecretsPropertiesTest do
  # The ring is global.
  use ExUnit.Case, async: false
  use ExUnitProperties

  import Busybody.Generators

  alias Busybody.Secrets

  @moduletag :property

  # The places that store secrets, as `Busybody.EncryptedMap` names them.
  @places ["sources.secrets", "users.two_step"]

  setup do
    keys = Application.fetch_env!(:busybody, :secret_keys)
    with_ring("first #{Base.encode64(:crypto.strong_rand_bytes(32))}")

    on_exit(fn ->
      Application.put_env(:busybody, :secret_keys, keys)
      Secrets.load!()
    end)
  end

  # As after a restart with a new `BUSYBODY_SECRET_KEYS`.
  defp with_ring(text) do
    Application.put_env(:busybody, :secret_keys, text)
    Secrets.load!()
  end

  defp place, do: one_of([member_of(@places), aad()])

  property "decrypts what it encrypted, with the same additional data" do
    check all plaintext <- plaintext(), aad <- place(), max_runs: runs(:pure) do
      assert plaintext |> Secrets.encrypt(aad) |> Secrets.decrypt(aad) == {:ok, plaintext}
    end
  end

  property "any change to a ciphertext makes it unreadable" do
    check all plaintext <- plaintext(),
              aad <- place(),
              ciphertext = Secrets.encrypt(plaintext, aad),
              tampered <- tamper(ciphertext),
              max_runs: runs(:pure) do
      assert Secrets.decrypt(tampered, aad) == :error
    end
  end

  property "other additional data cannot read it, so a secret copied to another column fails" do
    check all plaintext <- plaintext(),
              aad <- place(),
              other <- filter(place(), &(&1 != aad)),
              max_runs: runs(:pure) do
      assert plaintext |> Secrets.encrypt(aad) |> Secrets.decrypt(other) == :error
    end
  end

  property "the same plaintext never gives the same ciphertext twice" do
    check all plaintext <- plaintext(), aad <- place(), max_runs: runs(:pure) do
      assert iv(Secrets.encrypt(plaintext, aad)) != iv(Secrets.encrypt(plaintext, aad))
    end
  end

  property "after rotations, old ciphertexts still decrypt and new ones use the new key" do
    check all plaintexts <- list_of(plaintext(), min_length: 1, max_length: 5),
              rotations <- integer(1..3),
              aad <- place(),
              max_runs: runs(:pure) do
      old = Enum.map(plaintexts, &Secrets.encrypt(&1, aad))
      rotate(rotations)
      current = Secrets.current_id()

      for {plaintext, ciphertext} <- Enum.zip(plaintexts, old) do
        assert Secrets.decrypt(ciphertext, aad) == {:ok, plaintext}
        again = Secrets.encrypt(plaintext, aad)
        assert Secrets.key_id(again) == {:ok, current}
        assert Secrets.decrypt(again, aad) == {:ok, plaintext}
      end
    end
  end

  property "retiring keeps only the current key: older ciphertexts fail, current ones decrypt" do
    check all plaintext <- plaintext(),
              rotations <- integer(1..3),
              aad <- place(),
              max_runs: runs(:pure) do
      old = Secrets.encrypt(plaintext, aad)
      rotate(rotations)
      current = Secrets.encrypt(plaintext, aad)
      id = Secrets.current_id()

      {:set, text} = Secrets.retire_old()
      with_ring(text)

      assert Secrets.current_id() == id
      assert Secrets.decrypt(old, aad) == :error
      assert Secrets.decrypt(current, aad) == {:ok, plaintext}
    end
  end

  property "a key the ring does not have cannot read it" do
    check all plaintext <- plaintext(), aad <- place(), max_runs: runs(:pure) do
      ciphertext = Secrets.encrypt(plaintext, aad)
      rotate(1)
      {:set, text} = Secrets.retire_old()
      with_ring(text)
      assert Secrets.decrypt(ciphertext, aad) == :error
    end
  end

  defp iv(<<1, size, _id::binary-size(size), iv::binary-12, _rest::binary>>), do: iv

  defp rotate(times) do
    for _ <- 1..times do
      {:set, text} = Secrets.add_key(~D[2026-12-21])
      with_ring(text)
    end
  end
end
