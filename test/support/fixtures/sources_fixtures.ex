defmodule Busybody.SourcesFixtures do
  @moduledoc "Sources to use in tests."

  alias Busybody.Accounts.Organization
  alias Busybody.Repo
  alias Busybody.Sources.Source

  def source_fixture(attrs \\ %{}) do
    organization = Repo.insert!(%Organization{name: "Acme Srl"})

    %Source{
      organization_id: organization.id,
      name: "Source #{System.unique_integer([:positive])}",
      connector: "generic_list",
      interval_minutes: 60,
      confidence: 80
    }
    |> Map.merge(attrs)
    |> Repo.insert!()
  end
end
