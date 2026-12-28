defmodule Busybody.Intel.Score do
  @moduledoc """
  Scores an observable from what its sources report.

  Each report counts with its confidence, reduced by age: in full when the source has just seen
  the value, falling in a straight line to half when the report expires. Expired reports do not
  count. The score is the highest of these, plus a bonus for each further provider that
  agrees. Sources of one provider copy from each other, so together they count once.

  Age is relative to the life of the report, because an IP address changes hands within weeks
  while a file hash stays malicious.
  """

  @weights %{
    confidence_at_expiry: 0.5,
    per_extra_source: 10,
    max_extra_sources: 20,
    malicious: 70,
    suspicious: 30
  }

  @type report :: %{
          :source => String.t(),
          optional(:provider) => String.t() | nil,
          :confidence => 0..100,
          :last_seen => DateTime.t(),
          :expires_at => DateTime.t(),
          optional(atom()) => term()
        }
  @type verdict :: :malicious | :suspicious | :unknown
  @typedoc "The lines under \"Why\" on the indicator page, for the web layer to word."
  @type reason ::
          {:confidence, source :: String.t(), 0..100}
          | {:age, source :: String.t(), days :: pos_integer(), lost :: pos_integer()}
          | {:extra_sources, count :: pos_integer(), bonus :: pos_integer()}

  @doc "Expects one report per source."
  @spec compute([report()], DateTime.t()) :: {0..100, verdict(), [reason()]}
  def compute(reports, %DateTime{} = now) do
    reports
    |> Enum.filter(&DateTime.after?(&1.expires_at, now))
    |> Enum.map(&{aged_confidence(&1, now), &1})
    |> Enum.sort_by(fn {aged, report} -> {-aged, report.source} end)
    |> score(now)
  end

  defp score([], _now), do: {0, :unknown, []}

  defp score([{aged, best} | _] = aged_reports, now) do
    others = aged_reports |> Enum.uniq_by(fn {_aged, report} -> provider(report) end) |> tl()
    bonus = min(length(others) * @weights.per_extra_source, @weights.max_extra_sources)
    score = min(aged + bonus, 100)

    reasons =
      [{:confidence, best.source, best.confidence}] ++
        age_reason(best, aged, now) ++ extra_reason(length(others), bonus)

    {score, verdict(score), reasons}
  end

  # A source without a provider stands on its own.
  defp provider(report), do: report[:provider] || report.source

  defp aged_confidence(%{confidence: confidence} = report, now) do
    life = report.expires_at |> DateTime.diff(report.last_seen) |> max(1)
    age = now |> DateTime.diff(report.last_seen) |> max(0)
    round(confidence * (1 - (1 - @weights.confidence_at_expiry) * age / life))
  end

  defp age_reason(%{confidence: confidence}, confidence, _now), do: []

  defp age_reason(best, aged, now),
    do: [
      {:age, best.source, max(DateTime.diff(now, best.last_seen, :day), 1),
       best.confidence - aged}
    ]

  defp extra_reason(0, _bonus), do: []
  defp extra_reason(count, bonus), do: [{:extra_sources, count, bonus}]

  defp verdict(score) when score >= @weights.malicious, do: :malicious
  defp verdict(score) when score >= @weights.suspicious, do: :suspicious
  defp verdict(_score), do: :unknown
end
