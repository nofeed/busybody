defmodule Busybody.ExtractorTest do
  use ExUnit.Case, async: true

  alias Busybody.Extractor

  test "reads values separated by lines, spaces and commas, once each" do
    assert Extractor.extract("8.8.8.8, evil.com\n\n 8.8.8.8\tnonsense") == [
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
      assert Extractor.extract(unquote(raw)) == [
               %{type: unquote(type), value: unquote(value), raw: unquote(raw)}
             ]
    end
  end

  test "finds nothing in empty text" do
    assert Extractor.extract(" \n,") == []
  end
end
