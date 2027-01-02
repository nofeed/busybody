defmodule Busybody.Blocklists.Contents do
  @moduledoc """
  The query for what is on a blocklist: the observables its filter selects, and manual includes.

  Safety goes first. An excluded address also keeps out every network that overlaps it, and a false
  positive every network that contains it, because blocking the network would block the address.
  Excludes do not apply to manual includes, but false positives and the allowlist do.
  """

  import Ecto.Query

  alias Busybody.Allowlist
  alias Busybody.Blocklists.{Blocklist, Entry}
  alias Busybody.Intel.{FalsePositive, Normalise, Observable, SourceReport, TLP}

  require Allowlist.Entry

  @doc "Selects the type, value, ip, score, last_seen and expires_at, each value once."
  @spec query(Blocklist.t(), DateTime.t()) :: Ecto.Query.t()
  def query(%Blocklist{} = blocklist, now) do
    included = blocklist |> included() |> without_false_positives() |> without_allowed()

    listed =
      blocklist
      |> filtered(now)
      |> with_providers(blocklist, SourceReport.live(now))
      |> without_excluded(blocklist)
      |> without_false_positives()
      |> without_allowed()
      |> union(^included)

    from(e in subquery(listed))
  end

  @doc """
  Of `rows`, stored rows of the blocklist named `:item`, those that something keeps off it now. The
  same rules as for a new value, but for the filter.
  """
  @spec refused(Blocklist.t(), Ecto.Query.t()) :: Ecto.Query.t()
  def refused(%Blocklist{} = blocklist, rows) do
    own = from r in rows, where: exists(own()), select: map(r, [:type, :value, :ip])
    others = from r in without_own(rows), select: map(r, [:type, :value, :ip])
    unexcluded = others |> without_excluded(blocklist) |> union_all(^own)

    kept =
      from(r in subquery(unexcluded), as: :item)
      |> without_false_positives()
      |> without_allowed()

    same =
      from k in subquery(kept),
        where: k.type == parent_as(:item).type and k.value == parent_as(:item).value

    from r in rows, where: not exists(same)
  end

  @doc """
  Of `observables`, named `:item`, those that enough providers report for the blocklist. Counted as
  `Busybody.Intel.Score` does, also those that reported another hash of the same file, but without
  partial reports. `reports` are those that count, joined with their source.
  """
  @spec with_providers(Ecto.Query.t(), Blocklist.t(), Ecto.Query.t()) :: Ecto.Query.t()
  def with_providers(observables, %Blocklist{min_providers: 1}, _reports), do: observables

  def with_providers(observables, %Blocklist{min_providers: min}, reports) do
    # As an array: with an OR, PostgreSQL would read every report again for each value.
    linked =
      from l in "observable_links",
        where: l.observable_id == parent_as(:item).id,
        select: l.linked_id

    providers =
      from [r, s] in reports,
        where: not r.partial,
        where:
          fragment(
            "? = ANY (array_append(ARRAY(?), ?))",
            r.observable_id,
            subquery(linked),
            parent_as(:item).id
          ),
        select: count(coalesce(s.provider, s.name), :distinct)

    from o in observables, where: subquery(providers) >= ^min
  end

  @doc "Of `rows`, stored rows named `:item`, those that nobody put on their blocklist."
  @spec without_own(Ecto.Query.t()) :: Ecto.Query.t()
  def without_own(rows), do: from(r in rows, where: not exists(own()))

  # For a stored row named `:item`: the entry with which a person put it on its blocklist.
  defp own do
    from e in Entry,
      where: e.blocklist_id == parent_as(:item).blocklist_id and e.kind == :include,
      where: e.type == parent_as(:item).type and e.value == parent_as(:item).value
  end

  defp filtered(blocklist, now) do
    # One report is enough, and it must name the value alone, allow sharing it and have the label. A
    # stricter or a partial one from another source takes nothing off, and adds no label.
    allowing =
      from(r in SourceReport.live(now),
        where: r.observable_id == parent_as(:item).id and not r.partial,
        where: r.tlp in ^TLP.up_to(blocklist.max_tlp)
      )
      |> with_labels(blocklist.labels)

    from o in Observable,
      as: :item,
      where: o.expires_at > ^now and o.score >= ^blocklist.min_score and o.tags == ^[],
      where: exists(allowing),
      where: o.type in ^blocklist.types and o.verdict in ^blocklist.verdicts,
      select: map(o, [:type, :value, :ip, :score, :last_seen, :expires_at])
  end

  defp with_labels(reports, []), do: reports

  defp with_labels(reports, labels) do
    labels = Enum.map(labels, &String.downcase/1)

    from r in reports,
      where:
        fragment(
          "EXISTS (SELECT 1 FROM unnest(?) AS label WHERE lower(label) = ANY(?))",
          r.labels,
          type(^labels, {:array, :string})
        )
  end

  defp included(blocklist) do
    min = Normalise.min_prefixes()

    from e in Entry,
      as: :item,
      left_join: o in Observable,
      on: o.type == e.type and o.value == e.value,
      where: e.blocklist_id == ^blocklist.id and e.kind == :include,
      where:
        is_nil(e.ip) or
          fragment(
            "masklen(?) >= CASE family(?) WHEN 4 THEN ?::int ELSE ?::int END",
            e.ip,
            e.ip,
            ^min.ipv4,
            ^min.ipv6
          ),
      select: %{
        type: e.type,
        value: e.value,
        ip: e.ip,
        score: o.score,
        last_seen: o.last_seen,
        expires_at: o.expires_at
      }
  end

  defp without_excluded(query, blocklist) do
    excluded = from e in Entry, where: e.blocklist_id == ^blocklist.id and e.kind == :exclude

    without(query, excluded, [
      dynamic([e], e.type == parent_as(:item).type and e.value == parent_as(:item).value),
      dynamic([e], fragment("? && ?", e.ip, parent_as(:item).ip))
    ])
  end

  defp without_false_positives(query) do
    false_positives =
      from f in FalsePositive, join: o in assoc(f, :observable)

    # An array, read once: a join would compare every value with every false positive.
    query
    |> without(false_positives, [
      dynamic([f, o], o.type == parent_as(:item).type and o.value == parent_as(:item).value)
    ])
    |> where(
      as(:item).type not in [:ipv4_cidr, :ipv6_cidr] or
        not fragment("? >>= ANY (ARRAY(?))", as(:item).ip, subquery(FalsePositive.addresses()))
    )
  end

  # An array here too, for the same reason.
  defp without_allowed(query) do
    own_domains =
      from e in Allowlist.Entry, where: e.type == :domain and not e.preset, select: e.value

    query
    |> without(Allowlist.Entry, Allowlist.covers())
    |> where(
      as(:item).type != :domain or
        not fragment(
          "EXISTS (SELECT 1 FROM unnest(?) AS parent WHERE parent = ANY (ARRAY(?)))",
          Allowlist.Entry.parents(as(:item).value),
          subquery(own_domains)
        )
    )
  end

  # One condition at a time, so that PostgreSQL can use an index for each.
  defp without(query, others, conditions) do
    Enum.reduce(conditions, query, fn condition, query ->
      matching = from o in others, where: ^condition
      from q in query, where: not exists(matching)
    end)
  end
end
