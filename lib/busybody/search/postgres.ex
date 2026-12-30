defmodule Busybody.Search.Postgres do
  @moduledoc "Searches the observables table, using the `inet` operators for addresses and networks."

  @behaviour Busybody.Search

  import Ecto.Query

  alias Busybody.Intel
  alias Busybody.Intel.Observable
  alias Busybody.Repo

  @max_inside 100
  @batch_size 1_000
  @fields [:id, :type, :value, :tlp]

  @impl true
  def lookup([], _now), do: %{known: [], covered: [], missing: []}

  def lookup(matches, now) do
    networks =
      for %{type: type, value: value} when type in [:ipv4_cidr, :ipv6_cidr] <- matches, do: value

    addresses = for %{type: type, value: value} when type in [:ipv4, :ipv6] <- matches, do: value

    exact = exact(matches)
    around = around(addresses ++ networks)
    known_ips = count_inside(networks)
    known = known(matches, exact, around, inside(networks), known_ips, now)

    %{
      known: known,
      covered: covered(matches, exact, around, known),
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
    |> Enum.chunk_every(@batch_size)
    |> Enum.flat_map(fn batch ->
      batch
      |> Enum.map(&elem(&1, 0))
      |> Intel.assess(now)
      |> Enum.zip_with(batch, fn {observable, _reasons}, {_, relation} ->
        %{
          observable: Ecto.reset_fields(observable, [:source_reports]),
          relation: relation,
          known_ips: Map.get(known_ips, observable.value, 0)
        }
      end)
    end)
  end

  # `around` has the networks with the highest scores first.
  defp covered(matches, exact, around, known) do
    networks = Map.new(known, &{&1.observable.id, &1.observable})
    around = around |> Enum.reverse() |> Map.new(fn {network, value} -> {value, network.id} end)

    for %{type: type, value: value} = match <- matches,
        not is_map_key(exact, {type, value}),
        id = around[value],
        do: %{match: match, network: Map.fetch!(networks, id)}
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

    from(o in Observable, where: ^same, select: struct(o, @fields))
    |> Repo.all()
    |> Map.new(&{{&1.type, &1.value}, &1})
  end

  defp around(values) do
    Repo.all(
      from o in Observable,
        join: s in fragment("SELECT unnest(?::text[]) AS value", ^values),
        on: fragment("? >> ?::inet", o.ip, s.value),
        where: o.type in [:ipv4_cidr, :ipv6_cidr],
        order_by: [desc: o.score, asc: o.id],
        select: {struct(o, @fields), s.value}
    )
  end

  # Materialized: with the limit in the same query, PostgreSQL reads every stored address.
  defp inside(networks) do
    found =
      from [n, o] in addresses_inside(networks),
        select: %{id: o.id, score: o.score, value: n.value}

    best =
      from f in "found",
        order_by: [desc: f.score, asc: f.id],
        limit: @max_inside,
        select: %{id: f.id, value: f.value}

    from(b in subquery(best),
      join: o in Observable,
      on: o.id == b.id,
      order_by: [desc: o.score, asc: o.id],
      select: {struct(o, @fields), b.value}
    )
    |> with_cte("found", as: ^found, materialized: true)
    |> Repo.all()
  end

  defp count_inside(networks) do
    Repo.all(
      from [n, o] in addresses_inside(networks),
        group_by: n.value,
        select: {n.value, count(o.id)}
    )
    |> Map.new()
  end

  # A range for the B-tree index: `<<` needs a GiST index, which gets about 100 times slower as
  # addresses are added. The offset keeps this one index search for each network: a reused plan,
  # which can't know how many networks there are, would compare every address with every network.
  defp addresses_inside(networks) do
    inside =
      from o in Observable,
        where: o.type in [:ipv4, :ipv6],
        where: o.ip > parent_as(:network).first and o.ip <= parent_as(:network).last,
        offset: 0,
        select: %{id: o.id, score: o.score}

    from n in fragment(
           """
           SELECT value, value::inet AS first,
                  set_masklen(broadcast(value::inet), CASE family(value::inet) WHEN 4 THEN 32 ELSE 128 END) AS last
           FROM unnest(?::text[]) AS value
           """,
           ^networks
         ),
         as: :network,
         inner_lateral_join: o in subquery(inside),
         on: true
  end
end
