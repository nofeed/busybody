defmodule Busybody.Intel.ScoreTest do
  use ExUnit.Case, async: true

  alias Busybody.Intel.Score

  @now ~U[2026-12-20 12:00:00.000000Z]

  # {name, [{source, confidence, age in days, life in days}], score, verdict, reasons}
  for {name, reports, score, verdict, reasons} <- [
        {"no reports", [], 0, :unknown, []},
        {"one fresh report", [{"A", 90, 0, 30}], 90, :malicious, [{:confidence, "A", 90}]},
        {"malicious from 70", [{"A", 70, 0, 30}], 70, :malicious, [{:confidence, "A", 70}]},
        {"suspicious below 70", [{"A", 69, 0, 30}], 69, :suspicious, [{:confidence, "A", 69}]},
        {"suspicious from 30", [{"A", 30, 0, 30}], 30, :suspicious, [{:confidence, "A", 30}]},
        {"unknown below 30", [{"A", 29, 0, 30}], 29, :unknown, [{:confidence, "A", 29}]},
        {"half way to expiry", [{"A", 80, 15, 30}], 60, :suspicious,
         [{:confidence, "A", 80}, {:age, "A", 15, 20}]},
        {"a hash ages slowly", [{"A", 80, 15, 365}], 78, :malicious,
         [{:confidence, "A", 80}, {:age, "A", 15, 2}]},
        {"expired reports do not count", [{"A", 100, 31, 30}], 0, :unknown, []},
        {"expiring now does not count", [{"A", 100, 30, 30}], 0, :unknown, []},
        {"a second source", [{"A", 50, 0, 30}, {"B", 60, 0, 30}], 70, :malicious,
         [{:confidence, "B", 60}, {:extra_sources, 1, 10}]},
        {"the bonus has a limit",
         [{"A", 40, 0, 30}, {"B", 40, 0, 30}, {"C", 40, 0, 30}, {"D", 40, 0, 30}], 60,
         :suspicious, [{:confidence, "A", 40}, {:extra_sources, 3, 20}]},
        {"never above 100", [{"A", 100, 0, 30}, {"B", 100, 0, 30}], 100, :malicious,
         [{:confidence, "A", 100}, {:extra_sources, 1, 10}]},
        {"last seen in the future counts as now", [{"A", 80, -1, 30}], 80, :malicious,
         [{:confidence, "A", 80}]},
        {"the highest after ageing wins", [{"A", 90, 29, 30}, {"B", 60, 0, 30}], 70, :malicious,
         [{:confidence, "B", 60}, {:extra_sources, 1, 10}]}
      ] do
    test name do
      reports =
        for {source, confidence, age, life} <- unquote(Macro.escape(reports)) do
          last_seen = DateTime.add(@now, -age, :day)

          %{
            source: source,
            confidence: confidence,
            last_seen: last_seen,
            expires_at: DateTime.add(last_seen, life, :day)
          }
        end

      assert Score.compute(reports, @now) ==
               {unquote(score), unquote(verdict), unquote(Macro.escape(reasons))}
    end
  end

  test "sources of one provider count once" do
    report =
      &%{
        source: &1,
        provider: &2,
        confidence: &3,
        last_seen: @now,
        expires_at: DateTime.add(@now, 1, :day)
      }

    assert {50, _, [{:confidence, "A", 50}]} =
             Score.compute([report.("A", "P", 50), report.("B", "P", 40)], @now)

    assert {60, _, [{:confidence, "A", 50}, {:extra_sources, 1, 10}]} =
             Score.compute(
               [report.("A", "P", 50), report.("B", "P", 40), report.("C", nil, 40)],
               @now
             )
  end
end
