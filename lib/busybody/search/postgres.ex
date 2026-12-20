defmodule Busybody.Search.Postgres do
  @moduledoc "Searches the observables table, using the `inet` operators for addresses and networks."

  @behaviour Busybody.Search

  import Ecto.Query

  alias Busybody.Intel
  alias Busybody.Intel.Observable
  alias Busybody.Repo

  @max_inside 100

  @impl true
  def lookup([], _now), do: %{known: [], missing: []}

  def lookup(matches, now) do
    networks =
      for %{type: type, value: value} when type in [:ipv4_cidr, :ipv6_cidr] <- matches, do: value

    addresses = for %{type: type, value: value} when type in [:ipv4, :ipv6] <- matches, do: value

    exact = exact(matches)
    around = around(addresses ++ networks)
    known_ips = count_inside(networks)

    %{
      known: known(matches, exact, around, inside(networks), known_ips, now),
      missing: missing(matches, exact, around, known_ips)
    }
  end

  defp known(matches, exact, around, inside, known_ips, now) do
    exact =
      for %{type: type, value: value} <- matches,
          observable = exact[{type, value}],
          do: {observable, :exact}

    around = for {observable, value} <- around, do: {observable, {:contains, value}}
    inside = for {observable, value} <- inside, do: {observable, {:inside, value}}
    found = Enum.uniq_by(exact ++ around ++ inside, fn {observable, _} -> observable.id end)

    found
    |> Enum.map(&elem(&1, 0))
    |> Intel.assess(now)
    |> Enum.zip_with(found, fn {observable, _reasons}, {_, relation} ->
      %{
        observable: observable,
        relation: relation,
        known_ips: Map.get(known_ips, observable.value, 0)
      }
    end)
  end

  defp missing(matches, exact, around, known_ips) do
    covered = MapSet.new(around, &elem(&1, 1))

    for %{type: type, value: value} = match <- matches,
        not is_map_key(exact, {type, value}) and value not in covered,
        do: %{match: match, known_ips: Map.get(known_ips, value, 0)}
  end

  defp exact(matches) do
    same =
      matches
      |> Enum.group_by(& &1.type, & &1.value)
      |> Enum.reduce(dynamic(false), fn {type, values}, same ->
        dynamic([o], ^same or (o.type == ^type and o.value in ^values))
      end)

    from(o in Observable, where: ^same)
    |> Repo.all()
    |> Map.new(&{{&1.type, &1.value}, &1})
  end

  defp around(values) do
    Repo.all(
      from o in Observable,
        join: s in fragment("SELECT unnest(?::text[]) AS value", ^values),
        on: fragment("? >> ?::inet", o.ip, s.value),
        order_by: [desc: o.score, asc: o.id],
        select: {o, s.value}
    )
  end

  defp inside(networks) do
    Repo.all(
      from [o, s] in addresses_inside(networks),
        order_by: [desc: o.score, asc: o.id],
        limit: @max_inside,
        select: {o, s.value}
    )
  end

  defp count_inside(networks) do
    Repo.all(
      from [o, s] in addresses_inside(networks),
        group_by: s.value,
        select: {s.value, count(o.id)}
    )
    |> Map.new()
  end

  defp addresses_inside(networks) do
    from o in Observable,
      join: s in fragment("SELECT unnest(?::text[]) AS value", ^networks),
      on: fragment("? << ?::inet", o.ip, s.value),
      where: o.type in [:ipv4, :ipv6]
  end
end
