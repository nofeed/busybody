defmodule Busybody.Intel.NormalisePropertiesTest do
  use ExUnit.Case, async: true

  alias Busybody.Intel.Normalise

  # Found by "never raises, whatever the bytes".
  test "an address with bytes that are not UTF-8 is invalid" do
    for type <- [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr],
        value <- [<<128>>, <<"1.2.3.4", 255, "/8">>] do
      assert Normalise.normalise(type, value) == {:error, :invalid}
    end
  end
end
