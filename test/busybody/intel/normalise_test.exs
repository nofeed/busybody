defmodule Busybody.Intel.NormaliseTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Busybody.Intel.Normalise

  doctest Normalise

  @sha256 String.duplicate("Ab", 32)

  for {type, value, normal} <- [
        {:ipv4, "8.8.8.8", "8.8.8.8"},
        {:ipv6, "2A00:1450:4001:0::1", "2a00:1450:4001::1"},
        {:ipv4_cidr, "1.10.16.0/20", "1.10.16.0/20"},
        {:ipv4_cidr, "8.8.8.8/32", "8.8.8.8/32"},
        {:ipv4_cidr, "0.0.0.0/0", "0.0.0.0/0"},
        {:ipv6_cidr, "2a00:1450:ffff::/33", "2a00:1450:8000::/33"},
        {:domain, "xn--80ak6aa92e.COM", "xn--80ak6aa92e.com"},
        {:domain, "_dmarc.a-b.org.", "_dmarc.a-b.org"},
        {:email, "Bad.Guy@Example.com", "bad.guy@example.com"},
        {:url, "HTTPS://User:Pw@Evil.com:8443/A?b=C#d", "https://User:Pw@evil.com:8443/A?b=C#d"},
        {:url, "http://1.2.3.4:080/x|y[1]", "http://1.2.3.4:80/x|y[1]"},
        {:url, "http://[2A00::1]:81", "http://[2a00::1]:81"},
        {:url, "ftp://evil.com?x=a@b", "ftp://evil.com?x=a@b"},
        {:md5, String.duplicate("aF", 16), String.duplicate("af", 16)},
        {:sha1, String.duplicate("aF", 20), String.duplicate("af", 20)},
        {:sha256, @sha256, String.downcase(@sha256)}
      ] do
    test "normalises and classifies #{type} #{value}" do
      assert {:ok, unquote(type), unquote(normal), _tags} =
               Normalise.normalise(unquote(type), unquote(value))

      assert {:ok, unquote(type), unquote(normal), _tags} = Normalise.classify(unquote(value))
    end
  end

  for {type, value} <- [
        {:ipv4, "1.2.3"},
        {:ipv4, "1.2.3.256"},
        {:ipv4, "2a00::1"},
        {:ipv6, "8.8.8.8"},
        {:ipv4_cidr, "1.2.3.4"},
        {:ipv4_cidr, "1.2.3.4/33"},
        {:ipv4_cidr, "1.2.3.4/-1"},
        {:ipv4_cidr, "1.2.3.4/8/8"},
        {:domain, "localhost"},
        {:domain, "a..com"},
        {:domain, "-a.com"},
        {:domain, "a b.com"},
        {:domain, "1.2.3.4"},
        {:domain, String.duplicate("a", 64) <> ".com"},
        {:domain, ""},
        {:email, "a@b"},
        {:email, "@example.com"},
        {:email, "a@b@example.com"},
        {:url, "example.com/a"},
        {:url, "javascript://example.com/a"},
        {:url, "http:///a"},
        {:url, "http://example.com:99999/"},
        {:url, "http://[2a00::1/"},
        {:url, "http://example.com/a\n8.8.8.8"},
        {:sha256, String.duplicate("g", 64)},
        {:md5, String.duplicate("a", 33)}
      ] do
    test "rejects #{inspect(value)} as #{type}" do
      assert Normalise.normalise(unquote(type), unquote(value)) == {:error, :invalid}
    end
  end

  for {type, value} <- [
        {:ipv4, "10.1.2.3"},
        {:ipv4, "100.64.0.1"},
        {:ipv4, "127.0.0.1"},
        {:ipv4, "169.254.169.254"},
        {:ipv4, "172.31.255.255"},
        {:ipv4, "192.168.1.1"},
        {:ipv4, "198.19.0.1"},
        {:ipv4, "203.0.113.9"},
        {:ipv4, "255.255.255.255"},
        {:ipv4_cidr, "10.2.0.0/16"},
        {:ipv4_cidr, "0.0.0.0/0"},
        {:ipv4_cidr, "172.0.0.0/8"},
        {:ipv6, "::1"},
        {:ipv6, "fe80::1"},
        {:ipv6, "fd00::1"},
        {:ipv6, "2001:db8::1"},
        {:ipv6_cidr, "2000::/3"},
        {:url, "http://192.168.0.1/a"},
        {:url, "http://[::1]/a"}
      ] do
    test "#{type} #{value} is not public" do
      assert {:ok, _type, _value, [_ | _]} = Normalise.normalise(unquote(type), unquote(value))
    end
  end

  for {type, value} <- [
        {:ipv4, "100.128.0.1"},
        {:ipv4, "172.32.0.1"},
        {:ipv4, "198.20.0.1"},
        {:ipv4, "223.255.255.255"},
        {:ipv4_cidr, "1.10.16.0/20"},
        {:ipv6, "2a00:1450::1"},
        {:url, "http://8.8.8.8/a"},
        {:url, "http://evil.com/10.0.0.1"},
        {:domain, "evil.com"},
        {:md5, String.duplicate("a", 32)}
      ] do
    test "#{type} #{value} is public" do
      assert {:ok, _type, _value, []} = Normalise.normalise(unquote(type), unquote(value))
    end
  end

  # RFC 5952, and the forms of defang 0.1.1, except that a mapped address becomes IPv4.
  for {type, value, normal_type, normal} <- [
        {:ipv6, "::1:2", :ipv6, "::1:2"},
        {:ipv6, "2001:DB8:0:0:1:0:0:1", :ipv6, "2001:db8::1:0:0:1"},
        {:ipv6, "2001:db8:0:1:1:1:1:1", :ipv6, "2001:db8:0:1:1:1:1:1"},
        {:ipv6, "0:0:0:0:0:0:0:0", :ipv6, "::"},
        {:ipv6, "::ffff:8.8.8.8", :ipv4, "8.8.8.8"},
        {:ipv6, "::FFFF:0808:0808", :ipv4, "8.8.8.8"},
        {:ipv6_cidr, "::ffff:10.0.0.0/104", :ipv4_cidr, "10.0.0.0/8"},
        {:ipv6_cidr, "::ffff:0:0/95", :ipv6_cidr, "::fffe:0:0/95"},
        {:url, "http://[::ffff:8.8.8.8]/a", :url, "http://[::ffff:8.8.8.8]/a"},
        {:sha512, String.duplicate("Ab", 64), :sha512, String.duplicate("ab", 64)}
      ] do
    test "writes #{value} as #{normal}" do
      assert {:ok, unquote(normal_type), unquote(normal), _tags} =
               Normalise.normalise(unquote(type), unquote(value))
    end
  end

  for {value, tags} <- [
        {"10.1.2.3", [:private]},
        {"127.0.0.1", [:loopback]},
        {"169.254.169.254", [:link_local]},
        {"192.0.2.1", [:documentation]},
        {"224.0.0.1", [:multicast]},
        {"100.64.0.1", [:reserved]},
        {"192.88.99.1", [:reserved]},
        {"240.0.0.1", [:reserved]},
        {"::1", [:loopback]},
        {"::", [:reserved]},
        {"fd00::1", [:private]},
        {"fe80::1", [:link_local]},
        {"ff02::1", [:multicast]},
        {"2001:db8::1", [:documentation]},
        {"3fff::1", [:documentation]},
        {"2001:2::1", [:reserved]},
        {"4000::1", [:reserved]},
        {"64:ff9b::a00:1", [:private]},
        {"64:ff9b::808:808", []},
        {"2a00:1450::1", []},
        {"8.8.8.8", []},
        {"96.0.0.0/3", [:overlaps_loopback, :overlaps_reserved]},
        {"http://[fe80::1]/", [:link_local]},
        {"http://10.0.0.1:8080/", [:private]},
        {"http://evil.com/", []}
      ] do
    test "tags #{value} as #{inspect(tags)}" do
      assert {:ok, _type, _value, unquote(tags)} = Normalise.classify(unquote(value))
    end
  end

  property "never raises, and a normal form is stable and one line" do
    check all type <- member_of(Normalise.types()),
              value <- one_of([string(:printable), string(:ascii), looks_like()]) do
      case Normalise.normalise(type, value) do
        {:ok, type, normal, tags} ->
          assert Normalise.normalise(type, normal) == {:ok, type, normal, tags}
          refute normal =~ ~r/\s/u
          assert tags -- Normalise.tags() == []

        {:error, reason} ->
          assert reason == :invalid
      end
    end
  end

  property "every IPv4 address and network keeps its meaning" do
    check all bytes <- list_of(integer(0..255), length: 4), prefix <- integer(0..32) do
      ip = Enum.join(bytes, ".")
      assert {:ok, :ipv4, ^ip, _tags} = Normalise.classify(ip)
      assert {:ok, :ipv4_cidr, cidr, _tags} = Normalise.classify("#{ip}/#{prefix}")
      assert String.ends_with?(cidr, "/#{prefix}")
    end
  end

  defp looks_like do
    gen all scheme <- member_of(["", "http://", "ftp://", "a@"]),
            host <- string([?a..?c, ?0..?9, ?., ?:, ?[, ?], ?@, ?-], max_length: 20),
            rest <- member_of(["", "/", "/24", "?q", "#f", ".com", "\n"]) do
      scheme <> host <> rest
    end
  end
end
