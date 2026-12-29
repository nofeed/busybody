defmodule Busybody.ExtractorTest do
  use ExUnit.Case, async: true

  alias Busybody.Extractor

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

  test "finds nothing in empty text" do
    assert extract(" \n,") == []
  end
end
