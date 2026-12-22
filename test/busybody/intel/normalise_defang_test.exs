defmodule Busybody.Intel.NormaliseDefangTest do
  use ExUnit.Case, async: true

  alias Busybody.Intel.Normalise

  # `:ambiguous` says a domain may be a file name; it is not a tag of Normalise.
  for name <- ~w(chat.txt edr_alert.json phishing.eml vendor_report.txt) do
    test "defang's values in #{name} are in normal form" do
      text = File.read!(Path.join("test/fixtures/defang", unquote(name)))

      for match <- Defang.extract(text, types: Normalise.types()) do
        assert Normalise.normalise(match.type, match.value) ==
                 {:ok, match.type, match.value, match.tags -- [:ambiguous]}
      end
    end
  end
end
