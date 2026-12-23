defmodule BusybodyWeb.ClientIpTest do
  # The trusted proxies are global.
  use ExUnit.Case, async: false

  alias BusybodyWeb.ClientIp

  @proxy {172, 18, 0, 2}
  @stranger {203, 0, 113, 9}

  setup do
    on_exit(fn -> Application.put_env(:busybody, :trusted_proxies, []) end)
    Application.put_env(:busybody, :trusted_proxies, ["172.18.0.2", "2001:db8::/32"])
  end

  defp xff(value), do: [{"x-forwarded-for", value}]

  test "a client that sends the header itself keeps its own address" do
    assert ClientIp.from(@stranger, xff("1.2.3.4")) == @stranger
  end

  test "nobody is trusted unless configured" do
    Application.put_env(:busybody, :trusted_proxies, [])
    assert ClientIp.from(@proxy, xff("1.2.3.4")) == @proxy
  end

  test "behind a trusted proxy, the client is the last address it added" do
    assert ClientIp.from(@proxy, xff("1.2.3.4")) == {1, 2, 3, 4}
    assert ClientIp.from({0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}, xff("1.2.3.4")) == {1, 2, 3, 4}
  end

  test "an IPv4-mapped peer is its IPv4 address" do
    assert ClientIp.from({0, 0, 0, 0, 0, 0xFFFF, 0xAC12, 0x0002}, xff("1.2.3.4")) == {1, 2, 3, 4}
  end

  test "an IPv4-mapped peer is inside a trusted IPv4 network" do
    Application.put_env(:busybody, :trusted_proxies, ["10.0.0.0/8"])
    assert ClientIp.from({0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0001}, xff("1.2.3.4")) == {1, 2, 3, 4}
  end

  test "a trusted proxy that is not an address or network raises" do
    Application.put_env(:busybody, :trusted_proxies, ["caddy"])
    assert_raise ArgumentError, fn -> ClientIp.from(@proxy, xff("1.2.3.4")) end
  end

  test "what the client wrote before the proxy's entry is ignored" do
    assert ClientIp.from(@proxy, xff("6.6.6.6, 1.2.3.4")) == {1, 2, 3, 4}

    assert ClientIp.from(@proxy, [{"x-forwarded-for", "6.6.6.6"}, {"x-forwarded-for", "1.2.3.4"}]) ==
             {1, 2, 3, 4}
  end

  test "a client on a private network behind the proxy keeps its address" do
    assert ClientIp.from(@proxy, xff("192.168.1.5")) == {192, 168, 1, 5}
  end

  test "other headers are never read, since the proxy passes them on" do
    for header <- ["forwarded", "x-real-ip", "x-client-ip"] do
      value = if header == "forwarded", do: "for=6.6.6.6", else: "6.6.6.6"
      assert ClientIp.from(@proxy, [{header, value}]) == @proxy
      assert ClientIp.from(@proxy, [{header, value} | xff("1.2.3.4")]) == {1, 2, 3, 4}
    end
  end

  test "a malformed or missing header leaves the proxy's address" do
    for headers <- [xff("not an address"), xff(""), []] do
      assert ClientIp.from(@proxy, headers) == @proxy
    end
  end

  test "refuses to start with a proxy that is not an address or network" do
    assert ClientIp.check!() == :ok
    Application.put_env(:busybody, :trusted_proxies, ["caddy"])
    assert_raise ArgumentError, ~r/caddy/, &ClientIp.check!/0
  end
end
