defmodule Busybody.Blocklists.Effects do
  @moduledoc "What withdrawing or restoring a source would do to the blocklists, before somebody does it."

  import Ecto.Query

  alias Busybody.Blocklists.{Blocklist, Contents, Row, Versions}
  alias Busybody.Intel.{Observable, SourceReport, TLP}
  alias Busybody.Repo

  @type effect :: %{
          blocklist: Blocklist.t(),
          size: non_neg_integer(),
          values: non_neg_integer()
        }

  @doc """
  For each blocklist, how many values too few others report and nobody put there. More can leave: a
  value can fall below the lowest score.
  """
  @spec withdrawal(source_id :: integer(), DateTime.t()) :: [effect()]
  def withdrawal(source_id, now) do
    reports = where(SourceReport.live(now), [r], r.source_id != ^source_id)

    others =
      from r in subquery(reports),
        join: o in Observable,
        as: :item,
        on: o.id == r.observable_id,
        where: not r.partial,
        distinct: true,
        select: %{type: o.type, value: o.value}

    effects(fn blocklist ->
      from r in Contents.without_own(rows()),
        left_join: k in subquery(Contents.with_providers(others, blocklist, reports)),
        on: k.type == r.type and k.value == r.value,
        where: is_nil(k.type) and r.blocklist_id == ^blocklist.id
    end)
  end

  @doc """
  For each blocklist, about how many values of the source it gets back. Their score is only known
  after the restoring: here it is the confidence of the source.
  """
  @spec restoring(source_id :: integer(), DateTime.t()) :: [effect()]
  def restoring(source_id, now) do
    reports =
      from r in SourceReport,
        join: s in assoc(r, :source),
        where: r.expires_at > ^now and (is_nil(s.withdrawn_at) or s.id == ^source_id)

    effects(fn blocklist ->
      from(o in Observable,
        as: :item,
        join: r in SourceReport,
        on: r.observable_id == o.id and r.source_id == ^source_id,
        left_join: l in subquery(where(rows(), blocklist_id: ^blocklist.id)),
        on: l.type == o.type and l.value == o.value,
        where: is_nil(l.type) and r.expires_at > ^now and not r.partial,
        where: r.confidence >= ^blocklist.min_score,
        where: o.type in ^blocklist.types and r.tlp in ^TLP.up_to(blocklist.max_tlp)
      )
      |> Contents.with_providers(blocklist, reports)
    end)
  end

  defp rows, do: from(r in Row, as: :item, where: is_nil(r.removed))

  defp effects(changed) do
    for blocklist <- Repo.all(from b in Blocklist, order_by: b.name),
        values = Repo.aggregate(changed.(blocklist), :count),
        values > 0,
        do: %{blocklist: blocklist, size: Versions.size(blocklist), values: values}
  end
end
