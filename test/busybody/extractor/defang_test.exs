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

  test "on a line of values, a value wins over what defang finds inside it" do
    for zz <- ["evil.com.zz", "evil[.]com[.]zz"] do
      assert found(zz) == [{:domain, "evil.com.zz", 0}]

      assert found("#{zz} evil.com") ==
               [{:domain, "evil.com.zz", 0}, {:domain, "evil.com", byte_size(zz) + 1}]
    end

    for url <- ["http://evil.zz/a.com", "hxxp://evil[.]zz/a.com"],
        do: assert(found(url) == [{:url, "http://evil.zz/a.com", 0}])
  end

  test "reads names under unknown top-level domains" do
    for {text, matches} <- [
          {"evil.zz, 8.8.8.8", [domain: "evil.zz", ipv4: "8.8.8.8"]},
          {"see this:\ndc01.internal\n", [domain: "dc01.internal"]},
          {"evil.com.zz", [domain: "evil.com.zz"]},
          {"http://evil.com.zz/a", [url: "http://evil.com.zz/a"]},
          {"see http://evil.com.zz/a now", [url: "http://evil.com.zz/a"]},
          {"see evil[.]zz now", [domain: "evil.zz"]},
          {"see foo.zz now", []}
        ],
        do:
          assert(
            {text, for({type, value, _} <- found(text), do: {type, value})} == {text, matches}
          )
  end

  test "a URL with a comma is not cut into the values around the comma" do
    assert found("http://evil.com/a,8.8.8.8") == [{:url, "http://evil.com/a,8.8.8.8", 0}]
  end

  test "a network written as one of its hosts comes with the host" do
    assert found("on 1.2.3[.]4/24") == [{:ipv4_cidr, "1.2.3.0/24", 3}, {:ipv4, "1.2.3.4", 3}]
    assert found("1.2.3.0/24") == [{:ipv4_cidr, "1.2.3.0/24", 0}]
  end

  test "gives up after the timeout" do
    stub(Normalise, :types, fn -> Process.sleep(:infinity) end)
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

  @tag :property
  property "the parts hold every value once, and show no value before its part" do
    key = &{&1.type, &1.value}

    check all raws <- list_of(map(observable(), &elem(&1, 1)), min_length: 1, max_length: 50),
              text <- paste(raws ++ Enum.take(raws, 5)),
              size <- integer(1..10),
              max_runs: runs(:pure) do
      found = Extractor.Defang.extract(text)
      different = found |> Enum.map(key) |> Enum.uniq()
      count = max(ceil(length(different) / size), 1)
      parts = Enum.map(1..count, &Extractor.Defang.part(found, &1, size))

      assert Enum.map(parts, fn part -> Enum.map(part.values, key) end) ==
               if(different == [], do: [[]], else: Enum.chunk_every(different, size))

      assert Enum.map(parts, & &1.last?) == List.duplicate(false, count - 1) ++ [true]

      shown =
        Enum.map(parts, fn part -> part.mentions |> Enum.map(key) |> Enum.uniq() end)

      assert shown == Enum.map(parts, fn part -> Enum.map(part.values, key) end)

      starts = Enum.map(tl(parts), & &1.from)
      ends = parts |> Enum.drop(-1) |> Enum.map(&List.last(&1.mentions).start)
      assert Enum.zip_with(ends, starts, &<=/2) |> Enum.all?()
    end
  end

  # Around a comma, such as in `http://a.com/,'`, the two readers can differ.
  @tag :property
  property "a line that is one value gives exactly that value" do
    check all {_type, raw} <- observable(),
              raw <- defanged(String.replace(raw, ",", "")),
              max_runs: runs(:pure) do
      for value <- Extractor.extract(raw) do
        assert [match | host] = Extractor.Defang.extract("noise\n#{raw}\n")
        assert {match.type, match.value, match.raw} == {value.type, value.value, raw}
        assert length(host) == if(:host_bits in value.tags, do: 1, else: 0)
      end
    end
  end
end
