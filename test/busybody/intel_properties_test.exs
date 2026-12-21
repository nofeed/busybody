defmodule Busybody.IntelPropertiesTest do
  use Busybody.DataCase, async: false

  import Busybody.SourcesFixtures

  # Found by "no source can take IPv4 networks larger than /12".
  test "a source cannot be set to take a /11" do
    assert_raise Ecto.ConstraintError, fn -> source_fixture(%{min_ipv4_prefix: 11}) end
  end
end
