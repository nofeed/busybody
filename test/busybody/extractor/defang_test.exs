defmodule Busybody.Extractor.DefangTest do
  use ExUnit.Case, async: true
  use ExUnitProperties
  use Mimic

  import Busybody.Generators
  import ExUnit.CaptureLog

  alias Busybody.Extractor
  alias Busybody.Intel.Normalise

  defp found(text),
    do: for(match <- Extractor.Defang.extract(text), do: {match.type, match.value, match.start})

  test "adds the values of a line of values, with their position, where defang finds nothing" do
    assert found("é see foo.zz\r\n evil[.]zz,8.8.8.8 dc01.internal") ==
             [{:domain, "evil.zz", 16}, {:ipv4, "8.8.8.8", 26}, {:domain, "dc01.internal", 34}]
  end

  test "a network written as one of its hosts comes with the host" do
    assert found("on 1.2.3[.]4/24") == [{:ipv4_cidr, "1.2.3.0/24", 3}, {:ipv4, "1.2.3.4", 3}]
    assert found("1.2.3.0/24") == [{:ipv4_cidr, "1.2.3.0/24", 0}]
  end

  test "gives up after the timeout" do
    assert Extractor.Defang.extract("evil.com", 0) == {:error, :timeout}
  end

  test "a crash is logged without the text" do
    stub(Normalise, :types, fn -> raise ArgumentError, "secret.example" end)

    log =
      capture_log(fn ->
        assert Extractor.Defang.extract("secret.example", 5_000) == {:error, :crashed}
      end)

    assert log =~ "ArgumentError"
    refute log =~ "secret"
  end

  @tag :property
  property "only stored types come out, each where the text has it" do
    check all raws <- list_of(map(observable(), &elem(&1, 1)), max_length: 50),
              text <- one_of([paste(raws), constant(Enum.join(raws, "\n")), string(:utf8)]),
              max_runs: runs(:pure) do
      for match <- Extractor.Defang.extract(text) do
        assert match.type in Normalise.types()
        assert binary_part(text, match.start, match.length) == match.raw
      end
    end
  end

  # defang can find a part of a value, as `http://a.com/` in `http://a.com/!`, and that part counts.
  @tag :property
  property "a line that is a value never gives nothing" do
    check all {_type, raw} <- observable(), raw <- defanged(raw), max_runs: runs(:pure) do
      assert Extractor.extract(raw) == [] or Extractor.Defang.extract("noise\n#{raw}\n") != []
    end
  end
end
