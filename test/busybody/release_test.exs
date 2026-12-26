defmodule Busybody.ReleaseTest do
  use Busybody.DataCase, async: false

  alias Busybody.{Allowlist, Release}
  alias Busybody.Sources.Source

  test "migrate installs what ships with busybody, and changes nothing the second time" do
    assert Release.migrate() == :ok
    sources = Repo.all(Source)
    presets = Allowlist.count_presets()
    assert sources != []
    assert presets != []

    assert Release.migrate() == :ok
    assert Repo.all(Source) == sources
    assert Allowlist.count_presets() == presets
  end
end
