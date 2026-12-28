defmodule Busybody.Intel.ScorePropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Busybody.Generators

  alias Busybody.Intel.Score

  @moduletag :property

  @now ~U[2026-12-20 12:00:00.000000Z]

  property "the score is 0 to 100, the verdict follows from it, and a score has reasons" do
    check all reports <- reports(@now), max_runs: runs(:pure) do
      {score, verdict, reasons} = Score.compute(reports, @now)

      assert score in 0..100
      assert verdict == verdict(score)
      assert score == 0 or reasons != []
    end
  end

  property "a report that ends within a second of its last sighting counts until then" do
    check all report <- report(now: @now, source: constant(%{name: "a", provider: nil})),
              life <- integer(1..999_999),
              max_runs: runs(:pure) do
      brief = %{report | last_seen: @now, expires_at: DateTime.add(@now, life, :microsecond)}
      assert score([brief]) == brief.confidence
    end
  end

  property "more evidence never lowers the score" do
    check all reports <- reports(@now),
              extra <- report(now: @now, source: constant(%{name: "extra", provider: "extra"})),
              index <- integer(0..max(length(reports) - 1, 0)),
              raise_by <- integer(0..100),
              later <- integer(0..(30 * 86_400)),
              max_runs: runs(:pure) do
      score = score(reports)
      assert score([extra | reports]) >= score

      if reports != [] do
        assert score(
                 List.update_at(
                   reports,
                   index,
                   &%{&1 | confidence: min(&1.confidence + raise_by, 100)}
                 )
               ) >= score

        assert score(List.update_at(reports, index, &shift(&1, later))) >= score
      end
    end
  end

  property "reports lose weight with time, never gain it" do
    check all reports <- reports(@now),
              a <- integer(-400..400),
              b <- integer(-400..400),
              max_runs: runs(:pure) do
      {earlier, later} =
        {DateTime.add(@now, min(a, b), :day), DateTime.add(@now, max(a, b), :day)}

      assert score(reports, later) <= score(reports, earlier)
    end
  end

  property "a provider counts once: its other sources add nothing, a new provider never takes away" do
    check all reports <-
                uniq_list_of(report(now: @now, source: provided_source()),
                  uniq_fun: & &1.source,
                  min_length: 1,
                  max_length: 8
                ),
              other <- member_of(reports),
              same <- integer(0..100),
              new <- report(now: @now, source: constant(%{name: "new", provider: "new"})),
              max_runs: runs(:pure) do
      live = Enum.filter(reports, &DateTime.after?(&1.expires_at, @now))
      best = Enum.max_by(reports, &{score([&1]), &1.source})

      # As old as the best report, no more confident, from a provider that already counts.
      if other in live do
        copy = %{
          best
          | source: "copy",
            provider: other.provider,
            confidence: min(same, best.confidence)
        }

        assert score([copy | reports]) == score(reports)
      end

      assert score([new | reports]) >= score(reports)
    end
  end

  property "the order of the reports does not matter" do
    check all reports <- reports(@now), shuffled <- shuffle(reports), max_runs: runs(:pure) do
      assert Score.compute(shuffled, @now) |> Tuple.delete_at(2) ==
               Score.compute(reports, @now) |> Tuple.delete_at(2)
    end
  end

  defp provided_source, do: bind(filter(provider(), & &1), &source/1)

  defp score(reports, now \\ @now), do: reports |> Score.compute(now) |> elem(0)

  # The report seen later, with the same life.
  defp shift(report, seconds),
    do: %{
      report
      | last_seen: DateTime.add(report.last_seen, seconds),
        expires_at: DateTime.add(report.expires_at, seconds)
    }

  defp verdict(score) when score >= 70, do: :malicious
  defp verdict(score) when score >= 30, do: :suspicious
  defp verdict(_score), do: :unknown
end
