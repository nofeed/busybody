defmodule Busybody.ExtractorTest do
  use ExUnit.Case, async: true
  use Mimic

  import ExUnit.CaptureLog

  alias Busybody.Extractor
  alias Busybody.Intel.Normalise

  defp extract(text),
    do: text |> Extractor.extract() |> Enum.map(&Map.take(&1, [:type, :value, :raw]))

  test "reads values separated by lines, spaces and commas, once each" do
    assert extract("8.8.8.8, evil.com\n\n 8.8.8.8\tnonsense") == [
             %{type: :ipv4, value: "8.8.8.8", raw: "8.8.8.8"},
             %{type: :domain, value: "evil.com", raw: "evil.com"}
           ]
  end

  for {raw, type, value} <- [
        {"1[.]2[.]3[.]4", :ipv4, "1.2.3.4"},
        {"evil(.)com", :domain, "evil.com"},
        {"evil[dot]com", :domain, "evil.com"},
        {"hxxp://evil[.]com/a", :url, "http://evil.com/a"},
        {"hXXps[:]//evil.com", :url, "https://evil.com"},
        {"hxxps[://]evil.com", :url, "https://evil.com"},
        {"bad[at]evil[.]com", :email, "bad@evil.com"}
      ] do
    test "refangs #{raw}" do
      assert extract(unquote(raw)) == [
               %{type: unquote(type), value: unquote(value), raw: unquote(raw)}
             ]
    end
  end

  test "a URL keeps its commas, and other values are split at them" do
    assert extract("http://evil.com/a,b 8.8.8.8,evil.com") == [
             %{type: :url, value: "http://evil.com/a,b", raw: "http://evil.com/a,b"},
             %{type: :ipv4, value: "8.8.8.8", raw: "8.8.8.8"},
             %{type: :domain, value: "evil.com", raw: "evil.com"}
           ]
  end

  test "keeps a network written as one of its hosts beside the network itself" do
    assert [%{value: "1.2.3.0/24", tags: []}, %{value: "1.2.3.0/24", tags: [:host_bits]}] =
             Extractor.extract("1.2.3.0/24 1.2.3.4/24 1.2.3.0/24")
  end

  test "a text over 1 MB is refused before it is read" do
    reject(&Normalise.types/0)
    assert Extractor.extract(String.duplicate("a", 1_000_001), 5_000) == {:error, :too_long}
  end

  test "reads a text of 1 MB, and gives up after the timeout" do
    text = String.duplicate(" ", 999_993) <> "8.8.8.8"
    assert {:ok, [%{value: "8.8.8.8"}]} = Extractor.extract(text, 5_000)

    test = self()

    stub(Normalise, :types, fn ->
      send(test, {:reading, self()})
      Process.sleep(:infinity)
    end)

    assert Extractor.extract("8.8.8.8", 100) == {:error, :timeout}
    assert_receive {:reading, task}
    ref = Process.monitor(task)
    assert_receive {:DOWN, ^ref, :process, ^task, _reason}
  end

  test "a crash is logged without the text" do
    stub(Normalise, :types, fn -> raise ArgumentError, "secret.example" end)

    log =
      capture_log(fn ->
        assert Extractor.extract("secret.example", 5_000) == {:error, :crashed}
      end)

    assert log =~ "Reading a list of values raised ArgumentError"
    refute log =~ "secret"
  end

  test "finds nothing in empty text" do
    assert extract(" \n,") == []
  end
end
