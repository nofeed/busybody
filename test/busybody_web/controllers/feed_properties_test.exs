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

  property "a list without a filter serves exactly the values added by hand, minus the never-blocked",
           context do
    check all {never_block, candidates} <- feed_case(), max_runs: runs(:db) do
      rolled_back(fn ->
        {blocklist, token} = blocklist_fixture(context.scope, %{types: [], verdicts: []})
        context = %{context | blocklist: blocklist, token: token}
        source = source_fixture(%{confidence: 90, min_ipv4_prefix: 12})

        added =
          for {candidate, n} <- Enum.with_index(candidates),
              {key, _live, true} <-
                store(context, source, {candidate, {true, false, rem(n, 2) == 0}}),
              uniq: true,
              do: key

        never_block = Enum.map(never_block, &allow(context.scope, &1))

        {covered, expected} =
          Enum.split_with(added, fn key -> Enum.any?(never_block, &covered?(key, &1)) end)

        assert Enum.sort(served(context)) == Enum.sort(expected)

        covering = Allowlist.covering(for {type, value} <- added, do: %{type: type, value: value})
        assert covering |> Map.keys() |> Enum.sort() == Enum.sort(covered)
      end)
    end
  end

  property "a network is included only if it is public, not too large and not never-blocked",
           context do
    check all {never_block, _candidates} <- feed_case(),
              networks <-
                list_of(
                  one_of([
                    observable(:ipv4_cidr),
                    observable(:ipv6_cidr),
                    filter(
                      feed_candidate(never_block),
                      &(elem(&1, 0) in [:ipv4_cidr, :ipv6_cidr]),
                      100
                    )
                  ]),
                  max_length: 20
                ),
              max_runs: runs(:db) do
      rolled_back(fn ->
        never_block = Enum.map(never_block, &allow(context.scope, &1))

        for {type, raw} <- networks do
          {:ok, type, value, tags} = Normalise.normalise(type, raw)
          {:ok, {_ip, prefix}} = network({type, value})
          fits? = prefix >= if(type == :ipv4_cidr, do: 16, else: 32)
          public? = tags -- [:host_bits] == []
          blockable? = not Enum.any?(never_block, &covered?({type, value}, &1))
          entries = [%{type: type, value: value}]

          case Blocklists.put_entries(context.scope, context.blocklist, :include, entries) do
            :ok -> assert fits? and public? and blockable?
            {:error, {_reason, ^value}} -> refute fits? and public?
            {:error, {:allowlisted, ^value, _name}} -> refute blockable?
          end

          row = %{type: type, value: value, ip: Intel.ip(type, value), kind: :include}
          times = %{blocklist_id: context.blocklist.id, inserted_at: @now, updated_at: @now}
          Repo.insert_all(Blocklists.Entry, [Map.merge(row, times)], on_conflict: :nothing)
        end

        # Written with an IPv4 network inside IPv6, it would look smaller than it is.
        for {:ipv4_cidr, raw} <- networks, [ip, prefix] = String.split(raw, "/") do
          mapped = %{type: :ipv6_cidr, value: "::ffff:#{ip}/#{String.to_integer(prefix) + 96}"}

          assert Blocklists.put_entries(context.scope, context.blocklist, :include, [mapped]) ==
                   {:error, {:invalid, mapped.value}}
        end

        for {type, value} <- served(context), type in [:ipv4_cidr, :ipv6_cidr] do
          {:ok, {_ip, prefix}} = network({type, value})
          assert prefix >= if(type == :ipv4_cidr, do: 16, else: 32)
        end
      end)
    end
  end

  test "a value that defang refuses is not included", context do
    assert Blocklists.put_entries(context.scope, context.blocklist, :include, [
             %{type: :domain, value: "evil.c0m"}
           ]) == {:error, {:invalid, "evil.c0m"}}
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

  property "the tag changes when the list does, and a pull with the current tag gets 304",
           context do
    check all start <-
                list_of(tuple({ipv4_tuple(:public), integer(0..29)}),
                  min_length: 1,
                  max_length: 5
                ),
              operations <- list_of(operation(), min_length: 1, max_length: 5),
              other_tag <- string(:alphanumeric, length: 32),
              max_runs: runs(:feed) do
      rolled_back(fn ->
        {blocklist, token} = blocklist_fixture(context.scope, %{types: [:ipv4], min_score: 0})
        {other, _token} = blocklist_fixture(context.scope, %{types: [:ipv4], min_score: 0})
        source = source_fixture(%{confidence: 90})

        entries =
          for {ip, days} <- start, do: entry(:ipv4, text(ip), DateTime.add(@now, -days, :day))

        Intel.ingest(source, entries, @now)

        state =
          %{context | blocklist: blocklist, token: token}
          |> Map.merge(%{source: source, other: other, now: @now})

        Enum.reduce(operations, {state, version(state)}, fn operation, {state, before} ->
          [{_tag, text}, _csv] = before
          state = apply_operation(state, operation, String.split(text, "\n", trim: true))
          version = version(state)

          for {{tag, body}, {new_tag, new_body}} <- Enum.zip(before, version),
              body != new_body,
              do: assert(new_tag != tag)

          {state, version}
        end)

        context = %{context | blocklist: blocklist, token: token}
        first = pull(context, "txt")
        again = pull(context, "txt")
        [tag] = get_resp_header(first, "etag")

        assert get_resp_header(again, "etag") == [tag]
        assert response(again, 200) == response(first, 200)
        assert context |> pull("txt", tag) |> response(304) == ""
        assert context |> pull("txt", ~s("#{other_tag}")) |> response(200) == response(first, 200)
      end)
    end
  end

  defp operation do
    one_of([
      map(ipv4_tuple(:public), &{:report, text(&1)}),
      map(hex_hash(:sha256), &{:report_hash, &1}),
      map(integer(0..20), &{:false_positive, &1}),
      map(integer(0..20), &{:never_block, &1}),
      map(integer(0..20), &{:exclude, &1}),
      map(integer(1..40), &{:advance, &1}),
      map(ipv4_tuple(:public), &{:other_blocklist, text(&1)})
    ])
  end

  # The operations that pick a value pick one on the list, if there is one.
  defp apply_operation(state, {:report, ip}, _values), do: ingest(state, :ipv4, ip)
  defp apply_operation(state, {:report_hash, hash}, _values), do: ingest(state, :sha256, hash)

  defp apply_operation(state, {:advance, days}, _values),
    do: %{state | now: DateTime.add(state.now, days, :day)}

  defp apply_operation(state, {:other_blocklist, ip}, _values) do
    :ok = Blocklists.put_entries(state.scope, state.other, :include, [%{type: :ipv4, value: ip}])
    state
  end

  defp apply_operation(state, _operation, []), do: state

  defp apply_operation(state, {kind, n}, values) do
    value = Enum.at(values, rem(n, length(values)))

    case kind do
      :false_positive ->
        Intel.mark_false_positive(
          state.scope,
          Repo.get_by!(Observable, type: :ipv4, value: value)
        )

      :never_block ->
        Allowlist.add(state.scope, [%{type: :ipv4, value: value}], "Ours")

      :exclude ->
        Blocklists.put_entries(state.scope, state.blocklist, :exclude, [
          %{type: :ipv4, value: value}
        ])
    end

    state
  end

  defp ingest(state, type, value) do
    Intel.ingest(state.source, [entry(type, value, state.now)], state.now)
    state
  end

  defp version(state) do
    compute(state.blocklist, state.now)

    for format <- ["txt", "csv"] do
      conn = pull(state, format)
      {get_resp_header(conn, "etag"), response(conn, 200)}
    end
  end

  defp text(ip), do: ip |> :inet.ntoa() |> List.to_string()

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
  defp store(context, source, {{type, raw}, flags}) do
    case Normalise.normalise(type, raw) do
      {:ok, type, value, _tags} -> [report(context, source, {type, value}, flags)]
      {:error, :invalid} -> []
    end
  end

  defp report(context, source, {type, value} = key, {live?, false_positive?, include?}) do
    Intel.ingest(source, [entry(type, value, if(live?, do: @live, else: @expired))], @now)
    observable = Repo.get_by(Observable, type: type, value: value)
    if observable && false_positive?, do: Intel.mark_false_positive(context.scope, observable)

    include = [%{type: type, value: value}]

    included? =
      include? and
        Blocklists.put_entries(context.scope, context.blocklist, :include, include) == :ok

    {key, live? and observable != nil, included?}
  end

  # The values of the plain-text list, checked against the CSV list, with their types.
  defp served(context) do
    compute(context.blocklist)
    values = context |> pull("txt") |> response(200) |> String.split("\n", trim: true)
    rows = csv(context)

    assert length(rows) == length(values)

    for {value, [cell, type | _]} <- Enum.zip(values, rows) do
      assert cell in [value, "'" <> value]
      {String.to_existing_atom(type), value}
    end
  end

  defp csv(context) do
    compute(context.blocklist)
    [header | rows] = context |> pull("csv") |> response(200) |> String.split("\r\n", trim: true)
    assert header == "value,type,score,last_seen,expires_at"
    Enum.map(rows, &cells(&1, "", [], false))
  end

  defp pull(context, format, tag \\ nil) do
    conn = if tag, do: put_req_header(build_conn(), "if-none-match", tag), else: build_conn()
    get(conn, ~p"/feeds/#{"#{context.blocklist.slug}.#{format}"}?#{%{token: context.token}}")
  end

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
