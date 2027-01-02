defmodule Busybody.Sources.Connectors.GenericList do
  @moduledoc """
  A text file with one indicator per line. `#` and `;` start a comment.

  The file is read as it downloads. A compressed file is refused, not read as lines of junk. The
  comments above the first indicator are kept as the cursor, under `"header"`, once the whole
  file is read: they may hold the date and the copyright of the list.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Intel.Normalise
  alias Busybody.Sources.{HTTP, RefusedError}

  @max_line 4_096
  @too_long "of a line over 4,096 bytes"
  @max_header_lines 10
  @max_header_line 200
  # How gzip, zip, bzip2, xz and zstd files start.
  @compressed [
    <<0x1F, 0x8B>>,
    <<"PK", 3, 4>>,
    <<0xFD, "7zXZ", 0>>,
    <<0x28, 0xB5, 0x2F, 0xFD>>
    | for(level <- ?1..?9, do: <<"BZh", level>>)
  ]

  @impl true
  def kind, do: "List"

  @impl true
  def default_interval, do: 60

  @impl true
  def config_schema do
    [
      %{key: "url", label: "Address of the list", secret: false},
      %{
        key: "type",
        label: "Type of indicator",
        secret: false,
        options: Enum.map(Normalise.types(), &Atom.to_string/1)
      },
      %{key: "allow_http", label: "Allow plain http", secret: false, boolean: true}
    ]
  end

  @impl true
  def terms, do: nil

  @impl true
  def fetch(%{config: %{"url" => url, "type" => type} = config}, _cursor, _now) do
    type = Enum.find(Normalise.types(), &(Atom.to_string(&1) == type))
    schemes = if config["allow_http"] == true, do: ["https", "http"], else: ["https"]

    with {:ok, chunks} <- HTTP.request(url: url, schemes: schemes),
         do: {:ok, chunks |> lines() |> items(type)}
  end

  @impl true
  def to_reports({type, line}), do: {:ok, [%{type: type, value: line, raw: %{"line" => line}}]}

  # A line may be split between chunks. One that is too long keeps a byte more than the limit, so that
  # it still is too long when the rest arrives.
  defp lines(chunks) do
    chunks
    |> Stream.concat([:eof])
    |> Stream.transform("", fn
      :eof, rest ->
        {[rest], ""}

      chunk, rest ->
        {lines, [rest]} = (rest <> chunk) |> String.split("\n") |> Enum.split(-1)
        {lines, binary_slice(rest, 0, @max_line + 1)}
    end)
    |> Stream.reject(&(byte_size(&1) <= @max_line and String.trim(&1) == ""))
    |> Stream.with_index(fn line, index ->
      if index == 0 and String.starts_with?(line, @compressed),
        do: raise(RefusedError, reason: :compressed_file),
        else: line
    end)
  end

  defp items(lines, type) do
    Stream.transform(
      lines,
      fn -> {:header, []} end,
      fn
        line, state when byte_size(line) > @max_line ->
          {[{:rejected, @too_long, nil}], state}

        line, {place, header} ->
          case {line |> String.split(["#", ";"], parts: 2) |> hd() |> String.trim(), place} do
            {"", :header} -> {[], {:header, add_header(header, line)}}
            {"", :body} -> {[], {:body, header}}
            {value, _place} -> {[{:record, {type, value}}], {:body, header}}
          end
      end,
      fn {_place, header} -> {[{:cursor, %{"header" => Enum.reverse(header)}}], nil} end,
      fn _done -> :ok end
    )
  end

  # PostgreSQL stores no NUL and no invalid UTF-8.
  defp add_header(header, line) do
    if length(header) < @max_header_lines and String.printable?(line) do
      text = line |> String.trim() |> String.trim_leading(";") |> String.trim_leading("#")
      [text |> String.trim() |> String.slice(0, @max_header_line) | header]
    else
      header
    end
  end
end
