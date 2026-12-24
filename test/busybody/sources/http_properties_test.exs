defmodule Busybody.Sources.HTTPPropertiesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise
  import Busybody.Generators

  alias Busybody.Sources.HTTP

  @moduletag :property

  @metadata [{169, 254, 169, 254}, {0xFD00, 0xEC2, 0, 0, 0, 0, 0, 0x254}]

  defp nat64({a, b, c, d}), do: {0x64, 0xFF9B, 0, 0, 0, 0, a <<< 8 ||| b, c <<< 8 ||| d}

  defp address do
    one_of([
      ipv4_tuple(:any),
      ipv6_tuple(:any),
      map(ipv4_tuple(:any), &nat64/1),
      member_of(@metadata)
    ])
  end

  # Found by the property below: Erlang writes these as `fe80::1%01`.
  test "a link-local address with a zone is refused as internal" do
    for host <- ["fe80:1::1", "ff02:1::1"],
        do: assert(HTTP.request(url: "https://[#{host}]/") == {:error, :internal_address})
  end

  property "a request is refused before it is sent if and only if defang tags its address" do
    test = self()

    Req.Test.stub(HTTP, fn conn ->
      send(test, :sent)
      Plug.Conn.send_resp(conn, 200, "")
    end)

    check all ip <- address(), text <- ip_text(ip), max_runs: 5 * runs(:pure) do
      {type, host} = if tuple_size(ip) == 4, do: {:ipv4, text}, else: {:ipv6, "[#{text}]"}
      {:ok, _type, _value, tags} = Defang.normalise(type, text)

      case HTTP.request(url: "https://#{host}/") do
        {:ok, body} ->
          assert Enum.to_list(body) in [[], [""]]
          assert tags == []
          assert_received :sent

        {:error, reason} ->
          assert reason == :internal_address
          assert tags != []
          refute_received :sent
      end
    end
  end
end
