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

  test "a value stix refuses has no identifier" do
    assert {:error, %Stix.Error{}} = Busybody.Stix.observable(:url, "http://evil.example/x|y")
    assert Busybody.Stix.id(:url, "http://evil.example/x|y") == nil
  end
end
