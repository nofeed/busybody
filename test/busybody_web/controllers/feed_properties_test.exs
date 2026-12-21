defmodule BusybodyWeb.FeedPropertiesTest do
  # Not async: like the feed tests, runs store addresses that other tests store too.
  use BusybodyWeb.ConnCase, async: false
  use ExUnitProperties

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Busybody.DataCase, only: [rolled_back: 1]
  import Busybody.Generators
  import Busybody.SourcesFixtures
  import Ecto.Query, only: [from: 2]

  alias Busybody.{Allowlist, Blocklists, Intel, Repo}
  alias Busybody.Intel.{FalsePositive, Normalise, Observable}

  @moduletag :property_db

  @now ~U[2026-12-20 12:00:00.000000Z]
  # The endpoint reads the clock, so reports are live or expired by far.
  @live ~U[2099-01-01 00:00:00.000000Z]
  @expired ~U[2001-01-01 00:00:00.000000Z]

  setup do
    scope = user_scope_fixture()

    {blocklist, token} =
      blocklist_fixture(scope, %{
        types: Normalise.types(),
        verdicts: [:malicious, :suspicious, :unknown],
        min_score: 0,
        max_tlp: :red
      })

    %{scope: scope, blocklist: blocklist, token: token}
  end

  property "nothing never-blocked, internal, false or expired reaches a feed", context do
    check all {never_block, candidates} <- feed_case(),
              flags <- list_of(tuple({boolean(), rarely(), rarely()}), length: length(candidates)),
              max_runs: runs(:db) do
      rolled_back(fn ->
        never_block = Enum.map(never_block, &allow(context.scope, &1))

        source =
          source_fixture(%{confidence: 90, accepted_tags: Normalise.tags(), min_ipv4_prefix: 12})

        stored = candidates |> Enum.zip(flags) |> Enum.flat_map(&store(context, source, &1))
        live = for {key, true, _included} <- stored, into: MapSet.new(), do: key
        included = for {key, _live, true} <- stored, into: MapSet.new(), do: key

        false_positives =
          Repo.all(
            from f in FalsePositive, join: o in assoc(f, :observable), select: {o.type, o.value}
          )

        for {type, value} = key <- served(context) do
          refute Enum.find(never_block, &covered?(key, &1))
          assert {:ok, ^type, ^value, []} = Normalise.normalise(type, value)
          refute key in false_positives
          refute Enum.find(false_positives, &contains?(key, &1))
          assert key in live or key in included
        end
      end)
    end
  end

  property "no CSV cell starts a formula", context do
    check all values <-
                list_of(
                  one_of([observable(), map(email(domain()), &{:email, &1}), formula_email()]),
                  max_length: 20
                ),
              max_runs: runs(:db) do
      rolled_back(fn ->
        source = source_fixture(%{confidence: 90})

        Intel.ingest(
          source,
          Enum.map(values, fn {type, value} -> entry(type, value, @live) end),
          @now
        )

        for row <- csv(context), cell <- row do
          refute String.starts_with?(cell, ["=", "+", "-", "@", "\t", "\r"])
        end
      end)
    end
  end

  defp rarely, do: frequency([{4, constant(false)}, {1, constant(true)}])

  defp formula_email do
    gen all first <- member_of(~c"=+-"),
            rest <- string(Enum.to_list(?!..?~) -- [?@], min_length: 1, max_length: 20),
            domain <- domain() do
      {:email, <<first>> <> rest <> "@" <> domain}
    end
  end

  defp entry(type, value, last_seen),
    do: %{type: type, value: value, raw: %{}, last_seen: last_seen}

  defp allow(scope, {type, raw, preset}) do
    {:ok, type, value, _tags} = Normalise.normalise(type, raw)

    if preset do
      row = %{type: type, value: value, ip: Intel.ip(type, value), name: "Shipped", preset: true}

      Repo.insert_all(Allowlist.Entry, [Map.merge(row, %{inserted_at: @now, updated_at: @now})],
        on_conflict: :nothing
      )
    else
      :ok = Allowlist.add(scope, [%{type: type, value: value}], "Ours")
    end

    {type, value, preset}
  end

  # Each candidate is reported on its own, so a value is live when any of its reports is.
  defp store(context, source, {{type, raw}, {live?, false_positive?, include?}}) do
    with {:ok, type, value, _tags} <- Normalise.normalise(type, raw) do
      Intel.ingest(source, [entry(type, value, if(live?, do: @live, else: @expired))], @now)
      observable = Repo.get_by(Observable, type: type, value: value)
      if observable && false_positive?, do: Intel.mark_false_positive(context.scope, observable)

      included? =
        include? and
          Blocklists.put_entries(context.scope, context.blocklist, :include, [
            %{type: type, value: value}
          ]) == :ok

      [{{type, value}, live? and observable != nil, included?}]
    else
      {:error, :invalid} -> []
    end
  end

  # The values of the plain-text list, checked against the CSV list, with their types.
  defp served(context) do
    values = context |> pull("txt") |> response(200) |> String.split("\n", trim: true)
    rows = csv(context)

    assert length(rows) == length(values)

    for {value, [cell, type | _]} <- Enum.zip(values, rows) do
      assert cell in [value, "'" <> value]
      {String.to_existing_atom(type), value}
    end
  end

  defp csv(context) do
    [header | rows] = context |> pull("csv") |> response(200) |> String.split("\r\n", trim: true)
    assert header == "value,type,score,last_seen,expires_at"
    Enum.map(rows, &cells(&1, "", [], false))
  end

  defp pull(context, format),
    do:
      get(
        build_conn(),
        ~p"/feeds/#{"#{context.blocklist.slug}.#{format}"}?#{%{token: context.token}}"
      )

  defp cells(<<?", ?", rest::binary>>, cell, cells, true),
    do: cells(rest, cell <> ~s("), cells, true)

  defp cells(<<?", rest::binary>>, cell, cells, quoted), do: cells(rest, cell, cells, not quoted)
  defp cells(<<?,, rest::binary>>, cell, cells, false), do: cells(rest, "", [cell | cells], false)

  defp cells(<<char::utf8, rest::binary>>, cell, cells, quoted),
    do: cells(rest, cell <> <<char::utf8>>, cells, quoted)

  defp cells("", cell, cells, _quoted), do: Enum.reverse([cell | cells])

  # The allowlist's rules: an equal value; an address or network that overlaps; a subdomain of a
  # domain that a person added. A domain that ships with busybody covers only itself.
  defp covered?(key, {type, value, preset}) do
    key == {type, value} or overlap?(key, {type, value}) or
      (not preset and match?({:domain, _}, key) and type == :domain and
         String.ends_with?(elem(key, 1), "." <> value))
  end

  defp overlap?(a, b) do
    with {:ok, a} <- network(a), {:ok, b} <- network(b), do: covers?(a, b)
  end

  # A false positive keeps out every network that contains it.
  defp contains?(key, false_positive) do
    with {:ok, {_ip, prefix} = network} <- network(key),
         {:ok, {_fp, fp_prefix} = fp} <- network(false_positive) do
      fp_prefix >= prefix and covers?(network, fp)
    end
  end

  defp network({type, value}) when type in [:ipv4, :ipv6] do
    {:ok, ip} = :inet.parse_strict_address(String.to_charlist(value))
    {:ok, {ip, if(type == :ipv4, do: 32, else: 128)}}
  end

  defp network({type, value}) when type in [:ipv4_cidr, :ipv6_cidr] do
    [address, prefix] = String.split(value, "/")
    {:ok, ip} = :inet.parse_strict_address(String.to_charlist(address))
    {:ok, {ip, String.to_integer(prefix)}}
  end

  defp network(_key), do: false
end
