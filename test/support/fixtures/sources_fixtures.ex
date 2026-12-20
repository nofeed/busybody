defmodule Busybody.SourcesFixtures do
  @moduledoc "Sources to use in tests."

  alias Busybody.Repo
  alias Busybody.Sources.Source

  def source_fixture(attrs \\ %{}) do
    %Source{
      name: "Source #{System.unique_integer([:positive])}",
      connector: "generic_list",
      interval_minutes: 60,
      confidence: 80
    }
    |> Map.merge(attrs)
    |> Repo.insert!()
  end
end
