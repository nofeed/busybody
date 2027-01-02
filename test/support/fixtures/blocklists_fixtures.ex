defmodule Busybody.BlocklistsFixtures do
  @moduledoc "Blocklists to use in tests."

  import Ecto.Query

  alias Busybody.Blocklists
  alias Busybody.Blocklists.{Blocklist, Version, Versions}
  alias Busybody.Repo

  @doc "Returns the blocklist and its token."
  def blocklist_fixture(scope, attrs \\ %{}) do
    slug = "list-#{System.unique_integer([:positive])}"

    {:ok, blocklist, token} =
      Blocklists.create(scope, Map.merge(%{name: "Firewall", slug: slug}, attrs), 0)

    # As if it was made long ago: what a test stores next is not what its person confirmed.
    Repo.update_all(where(Blocklist, id: ^blocklist.id), set: [confirmed: nil, waiting: []])

    {blocklist, token}
  end

  @doc "Computes what is on the blocklist as of `now`, as a job does after a change."
  def compute(blocklist, now \\ DateTime.utc_now()),
    do: Versions.compute(where(Blocklist, id: ^blocklist.id), now)

  @doc "Makes the blocklists, and every stored change of them, `minutes` older."
  def changed_before(minutes) do
    Repo.update_all(
      from(v in Version,
        update: [set: [inserted_at: datetime_add(v.inserted_at, ^(-minutes), "minute")]]
      ),
      []
    )

    Repo.update_all(
      from(b in Blocklist,
        update: [set: [filling_until: datetime_add(b.filling_until, ^(-minutes), "minute")]]
      ),
      []
    )
  end

  @doc "The rows that a client gets once the blocklist is computed as of `now`."
  def pulled(blocklist, now) do
    compute(blocklist, now)
    blocklist |> Repo.reload!() |> pages(nil)
  end

  defp pages(blocklist, last) do
    case Blocklists.page(blocklist, last, DateTime.utc_now()) do
      [] -> []
      rows -> rows ++ pages(blocklist, List.last(rows))
    end
  end
end
