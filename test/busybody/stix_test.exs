defmodule Busybody.StixTest do
  use ExUnit.Case, async: true

  alias Busybody.Intel.Normalise

  doctest Busybody.Stix

  test "every type has an observable, with the identifier stix gives it" do
    for {type, value} <- [
          ipv4: "8.8.8.8",
          ipv4_cidr: "1.10.16.0/20",
          ipv6: "2a00:1450::1",
          ipv6_cidr: "2a00:1450::/32",
          domain: "evil.example",
          url: "https://evil.example/a",
          email: "a@evil.example",
          md5: String.duplicate("a", 32),
          sha1: String.duplicate("a", 40),
          sha256: String.duplicate("a", 64),
          sha512: String.duplicate("a", 128)
        ] do
      assert {:ok, %{id: id}} = Busybody.Stix.observable(type, value)
      assert Busybody.Stix.id(type, value) == id
    end

    assert Normalise.types() -- [:ipv4, :ipv4_cidr, :ipv6, :ipv6_cidr, :domain, :url, :email] ==
             [:md5, :sha1, :sha256, :sha512]
  end

  test "a value ANDed with another condition is partial, unless it is a hash of the same file" do
    values = fn text ->
      {:ok, pattern} = Stix.Pattern.parse(text)
      Busybody.Stix.pattern_values(pattern)
    end

    md5 = String.duplicate("a", 32)

    assert values.("[ipv4-addr:value = '8.8.8.8' OR domain-name:value = 'evil.example']") ==
             [{:ipv4, "8.8.8.8", false}, {:domain, "evil.example", false}]

    assert values.("[url:value = 'http://a.example/' AND url:value = 'http://b.example/']") ==
             [{:url, "http://a.example/", true}, {:url, "http://b.example/", true}]

    assert values.("[file:hashes.MD5 = '#{md5}' AND file:size = '10']") == [{:md5, md5, false}]

    assert values.("[file:hashes.MD5 = '#{md5}'] AND [ipv4-addr:value = '8.8.8.8']") ==
             [{:md5, md5, true}, {:ipv4, "8.8.8.8", true}]

    # Whole anywhere is whole.
    assert values.(
             "[ipv4-addr:value = '8.8.8.8'] OR ([ipv4-addr:value = '8.8.8.8'] AND [file:name = 'a'])"
           ) == [{:ipv4, "8.8.8.8", false}]

    assert values.(
             "[ipv4-addr:value = '8.8.8.8'] OR [ipv4-addr:value = '8.8.8.8' AND ipv4-addr:value = '9.9.9.9']"
           ) == [{:ipv4, "8.8.8.8", false}, {:ipv4, "9.9.9.9", true}]
  end

  test "a value stix refuses has no identifier" do
    assert {:error, %Stix.Error{}} = Busybody.Stix.observable(:url, "http://evil.example/x|y")
    assert Busybody.Stix.id(:url, "http://evil.example/x|y") == nil
  end
end
