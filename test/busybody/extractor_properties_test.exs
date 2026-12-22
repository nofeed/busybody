defmodule Busybody.ExtractorPropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Busybody.Generators

  alias Busybody.Extractor

  @moduletag :property

  # Found by "never raises, whatever the bytes".
  test "text that is not UTF-8 still gives its indicators" do
    assert found(<<"8.8.8.8 ", 128, " evil.com">>) == [ipv4: "8.8.8.8", domain: "evil.com"]
  end

  # Found by "a defanged indicator gives what the indicator gives".
  test "fxp is ftp" do
    assert found("fxp://evil[.]com/a") == [url: "ftp://evil.com/a"]
  end

  property "a defanged indicator gives what the indicator gives" do
    check all {_type, raw} <- observable(), defanged <- defanged(raw), max_runs: runs(:pure) do
      assert found(defanged) == found(raw)
    end
  end

  property "separators and noise around indicators do not change what is found" do
    check all raws <- list_of(map(observable(), &elem(&1, 1)), max_length: 50),
              paste <- paste(raws),
              max_runs: runs(:pure) do
      assert MapSet.new(found(paste)) == raws |> Enum.flat_map(&found/1) |> MapSet.new()
    end
  end

  property "never raises, whatever the bytes" do
    check all text <- one_of([binary(max_length: 65_536), string(:utf8, max_length: 4096)]),
              max_runs: 20 do
      assert is_list(Extractor.extract(text))
    end
  end

  defp found(text), do: text |> Extractor.extract() |> Enum.map(&{&1.type, &1.value})
end
