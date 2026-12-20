defmodule Busybody.Blocklists.Contents do
  @moduledoc """
  The query for what is on a blocklist: the observables its filter selects, and manual includes.

  Safety goes first. An excluded address also keeps out every network that overlaps it, and a false
  positive every network that contains it, because blocking the network would block the address.
  Excludes do not apply to manual includes, but false positives do.
  """

  import Ecto.Query

  alias Busybody.Blocklists.{Blocklist, Entry}
  alias Busybody.Intel.{FalsePositive, Observable, SourceReport, TLP}

  @doc "Selects the type, value, score, last_seen, expires_at and updated_at, each value once."
  @spec query(Blocklist.t(), DateTime.t()) :: Ecto.Query.t()
  def query(%Blocklist{} = blocklist, now) do
    included = blocklist |> included() |> without_false_positives(blocklist)

    listed =
      blocklist
      |> filtered(now)
      |> without_excluded(blocklist)
      |> without_false_positives(blocklist)
      |> union(^included)

    from(e in subquery(listed))
  end

  defp filtered(blocklist, now) do
    from(o in Observable,
      as: :item,
      where: o.expires_at > ^now and o.score >= ^blocklist.min_score,
      where: o.type in ^blocklist.types and o.verdict in ^blocklist.verdicts,
      where: o.tlp in ^TLP.up_to(blocklist.max_tlp),
      select: map(o, [:type, :value, :score, :last_seen, :expires_at, :updated_at])
    )
    |> with_labels(blocklist.labels, now)
  end

  defp with_labels(query, [], _now), do: query

  defp with_labels(query, labels, now) do
    labels = Enum.map(labels, &String.downcase/1)

    reports =
      from r in SourceReport,
        where: r.observable_id == parent_as(:item).id and r.expires_at > ^now,
        where:
          fragment(
            "EXISTS (SELECT 1 FROM unnest(?) AS label WHERE lower(label) = ANY(?))",
            r.labels,
            type(^labels, {:array, :string})
          )

    from q in query, where: exists(reports)
  end

  defp included(blocklist) do
    from e in Entry,
      as: :item,
      left_join: o in Observable,
      on: o.type == e.type and o.value == e.value,
      where: e.blocklist_id == ^blocklist.id and e.kind == :include,
      select: %{
        type: e.type,
        value: e.value,
        score: o.score,
        last_seen: o.last_seen,
        expires_at: o.expires_at,
        updated_at: coalesce(o.updated_at, e.updated_at)
      }
  end

  defp without_excluded(query, blocklist) do
    excluded =
      from e in Entry,
        where: e.blocklist_id == ^blocklist.id and e.kind == :exclude,
        where:
          (e.type == parent_as(:item).type and e.value == parent_as(:item).value) or
            fragment("? && ?", e.ip, parent_as(:item).ip)

    from q in query, where: not exists(excluded)
  end

  defp without_false_positives(query, blocklist) do
    false_positives =
      from f in FalsePositive,
        join: o in assoc(f, :observable),
        where: f.organization_id == ^blocklist.organization_id,
        where:
          (o.type == parent_as(:item).type and o.value == parent_as(:item).value) or
            fragment("? <<= ?", o.ip, parent_as(:item).ip)

    from q in query, where: not exists(false_positives)
  end
end
