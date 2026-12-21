defmodule Busybody.ExtractorPropertiesTest do
  use ExUnit.Case, async: true

  alias Busybody.Extractor

  # Found by "never raises, whatever the bytes".
  test "text that is not UTF-8 still gives its indicators" do
    assert found(<<"8.8.8.8 ", 128, " evil.com">>) == [ipv4: "8.8.8.8", domain: "evil.com"]
  end

  # Found by "a defanged indicator gives what the indicator gives".
  test "fxp is ftp" do
    assert found("fxp://evil[.]com/a") == [url: "ftp://evil.com/a"]
  end

  defp found(text), do: text |> Extractor.extract() |> Enum.map(&{&1.type, &1.value})
end
