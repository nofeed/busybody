defmodule Busybody.SecretsTest do
  # The ring is global.
  use ExUnit.Case, async: false

  @moduletag :capture_log

  import Busybody.SecretsFixtures

  alias Busybody.Secrets

  @aad "sources.secrets"

  setup do
    keys = Application.fetch_env!(:busybody, :secret_keys)

    on_exit(fn ->
      Application.put_env(:busybody, :secret_keys, keys)
      Secrets.load!()
    end)
  end

  test "decrypts the NIST GCM test case 14 (AES-256, zero key and IV)" do
    with_ring("nist #{Base.encode64(<<0::256>>)}")
    tag = Base.decode16!("D0D1C8A799996BF0265B98B5D48AB919")
    data = Base.decode16!("CEA7403D4D606B6E074EC5D3BAF39D18")

    assert Secrets.decrypt(<<1, 4, "nist", 0::96, tag::binary, data::binary>>, "") ==
             {:ok, <<0::128>>}
  end

  test "a round trip, with a new IV every time" do
    a = Secrets.encrypt("secret", @aad)
    b = Secrets.encrypt("secret", @aad)
    assert a != b
    assert Secrets.decrypt(a, @aad) == {:ok, "secret"}
    assert Secrets.key_id(a) == {:ok, "test"}
    refute a =~ "secret"
  end

  test "a change to any byte makes it unreadable" do
    encrypted = Secrets.encrypt("secret", @aad)

    for i <- 0..(byte_size(encrypted) - 1) do
      <<before::binary-size(^i), byte, rest::binary>> = encrypted

      assert Secrets.decrypt(<<before::binary, Bitwise.bxor(byte, 1), rest::binary>>, @aad) ==
               :error
    end

    assert Secrets.decrypt(binary_part(encrypted, 0, byte_size(encrypted) - 1), @aad) == :error
  end

  test "another column cannot read it" do
    assert "secret" |> Secrets.encrypt(@aad) |> Secrets.decrypt("users.two_step") == :error
  end

  test "an unknown key cannot read it" do
    encrypted = Secrets.encrypt("secret", @aad)
    with_ring("other #{Base.encode64(String.duplicate("o", 32))}")
    assert Secrets.decrypt(encrypted, @aad) == :error
  end

  test "refuses keys that are not 32 bytes, and rings that are not well formed" do
    for text <- [
          "short #{Base.encode64(String.duplicate("s", 31))}",
          "long #{Base.encode64(String.duplicate("l", 33))}",
          "nokey",
          "bad not-base64!",
          "",
          "a #{Base.encode64(<<0::256>>)}\na #{Base.encode64(<<1::256>>)}"
        ] do
      assert_raise ArgumentError, fn -> with_ring(text) end
    end
  end

  describe "a key file" do
    @describetag :tmp_dir

    test "is created on first boot, readable only by its owner", %{tmp_dir: dir} do
      path = key_file_fixture(dir)
      today = Date.to_iso8601(Date.utc_today())
      assert Secrets.current_id() == "#{today}.1"
      assert File.stat!(path).mode |> Bitwise.band(0o777) == 0o600
      assert [line] = path |> File.read!() |> String.split("\n", trim: true)
      assert [_id, key] = String.split(line)
      assert byte_size(Base.decode64!(key)) == 32
      refute File.exists?(path <> ".tmp")
    end

    test "gains a key with a new id at each rotation, and reads with the older ones", %{
      tmp_dir: dir
    } do
      path = key_file_fixture(dir)
      old = Secrets.encrypt("secret", @aad)
      today = Date.utc_today()

      assert Secrets.add_key(today) == :ok
      assert Secrets.add_key(today) == :ok
      assert Secrets.current_id() == "#{Date.to_iso8601(today)}.3"
      assert Secrets.decrypt(old, @aad) == {:ok, "secret"}

      assert Secrets.retire_old() == :ok
      assert Secrets.decrypt(old, @aad) == :error
      assert [_one] = path |> File.read!() |> String.split("\n", trim: true)
    end
  end

  test "with the keys in the environment, a rotation gives the new value to set" do
    assert {:set, text} = Secrets.add_key(~D[2026-12-21])
    assert ["2026-12-21.1 " <> _, "test " <> _] = String.split(text, "\n", trim: true)
    assert Secrets.current_id() == "test"
  end

  defp with_ring(text) do
    Application.put_env(:busybody, :secret_keys, text)
    Secrets.load!()
  end
end
