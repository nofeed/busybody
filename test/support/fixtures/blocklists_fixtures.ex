defmodule Busybody.BlocklistsFixtures do
  @moduledoc "Blocklists to use in tests."

  alias Busybody.Blocklists

  @doc "Returns the blocklist and its token."
  def blocklist_fixture(scope, attrs \\ %{}) do
    slug = "list-#{System.unique_integer([:positive])}"

    {:ok, blocklist, token} =
      Blocklists.create(scope, Map.merge(%{name: "Firewall", slug: slug}, attrs))

    {blocklist, token}
  end
end
