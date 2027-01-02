defmodule Busybody.Sources.Connectors.GenericListTest do
  use ExUnit.Case, async: true

  alias Busybody.Sources.Connectors.GenericList
  alias Busybody.Sources.{HTTP, RefusedError}

  @limit 4_096
  @rejected {:rejected, "of a line over 4,096 bytes", nil}

  defp read(pieces) do
    Req.Test.stub(HTTP, fn conn ->
      Enum.reduce(pieces, Plug.Conn.send_chunked(conn, 200), fn piece, conn ->
        {:ok, conn} = Plug.Conn.chunk(conn, piece)
        conn
      end)
    end)

    config = %{"url" => "https://lists.example/a.txt", "type" => "ipv4"}
    {:ok, items} = GenericList.fetch(%{config: config}, nil, DateTime.utc_now())
    Enum.to_list(items)
  end

  defp address(value), do: {:record, {:ipv4, value}}
  defp cursor(header \\ []), do: {:cursor, %{"header" => header}}

  # Cut at the limit, or joined from its two ends, each of these would give an address.
  defp long_lines do
    [
      String.duplicate(" ", @limit) <> "1.1.1.1",
      "1.1.1.1" <> String.duplicate(" ", @limit),
      "1.1.1.1 # " <> String.duplicate("x", @limit),
      "1.1." <> String.duplicate("x", @limit) <> "1.1",
      String.duplicate(" ", @limit + 1)
    ]
  end

  test "a line of 4,096 bytes is read" do
    line = String.pad_trailing("1.1.1.1 # ", @limit, "x")
    assert read([line <> "\n"]) == [address("1.1.1.1"), cursor()]
    assert read([line <> "x\n"]) == [@rejected, cursor()]
  end

  test "a longer one is rejected whole, and the lines around it are read" do
    read = for line <- long_lines(), do: read(["8.8.8.8\n#{line}\r\n9.9.9.9\n"])
    assert Enum.uniq(read) == [[address("8.8.8.8"), @rejected, address("9.9.9.9"), cursor()]]
  end

  test "a longer one is rejected once, wherever it is split into three pieces" do
    read =
      for line <- long_lines(),
          size = byte_size(line),
          first <- 0..size,
          second <- Enum.uniq([first, div(first + size, 2), size]) do
        read([
          "8.8.8.8\n" <> binary_part(line, 0, first),
          binary_part(line, first, second - first),
          binary_part(line, second, size - second) <> "\n9.9.9.9"
        ])
      end

    assert Enum.uniq(read) == [[address("8.8.8.8"), @rejected, address("9.9.9.9"), cursor()]]
  end

  test "a longer one above the first value leaves the other comments" do
    comment = "# " <> String.duplicate("x", @limit)

    assert read(["# a\n#{comment}\n# b\n8.8.8.8\n"]) ==
             [@rejected, address("8.8.8.8"), cursor(["a", "b"])]
  end

  test "a compressed file without a line end is still refused as one" do
    file = <<0x1F, 0x8B>> <> String.duplicate("x", @limit)
    for pieces <- [[file], [file, "x"]], do: assert_raise(RefusedError, fn -> read(pieces) end)
  end

  test "a file that is one endless line is one rejected line" do
    assert read(List.duplicate(String.duplicate("1", 1_000), 100)) == [@rejected, cursor()]
  end
end
