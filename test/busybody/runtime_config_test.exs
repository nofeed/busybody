defmodule Busybody.RuntimeConfigTest do
  use ExUnit.Case, async: false

  defp url(address) do
    env = %{
      "BUSYBODY_URL" => address,
      "DATABASE_URL" => "ecto://u:p@db/busybody",
      "SECRET_KEY_BASE" => "x"
    }

    before = Map.new(env, fn {name, _value} -> {name, System.get_env(name)} end)
    on_exit(fn -> System.put_env(before) end)
    System.put_env(env)

    Config.Reader.read!("config/runtime.exs", env: :prod)[:busybody][BusybodyWeb.Endpoint][:url]
  end

  test "links have the public address" do
    assert url("http://localhost:4000") == [scheme: "http", host: "localhost", port: 4000]

    assert url("https://busybody.example.com/") ==
             [scheme: "https", host: "busybody.example.com", port: 443]

    assert url("https://intel.example.com:8443")[:port] == 8443
  end

  test "an address that can't work stops the start" do
    for address <- [
          nil,
          "",
          "busybody.example.com",
          "http://busybody.example.com",
          "ftp://localhost",
          "https://",
          "https://example.com/busybody"
        ],
        do: assert_raise(RuntimeError, ~r/BUSYBODY_URL/, fn -> url(address) end)
  end
end
