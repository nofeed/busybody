defmodule Busybody.Sources.Connectors.GenericList do
  @moduledoc """
  A text file with one indicator per line. `#` and `;` start a comment.

  The file is read as it downloads. An admin chooses the address, which may be on the internal
  network on purpose, so it is not restricted beyond `http` and `https`.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Intel.Indicator
  alias Busybody.Sources.HTTP

  @max_line 4_096

  @impl true
  def kind, do: "List"

  @impl true
  def default_interval, do: 60

  @impl true
  def config_schema do
    [
      %{key: "url", label: "Address of the list", secret: false},
      %{key: "type", label: "Type of indicator", secret: false}
    ]
  end

  @impl true
  def terms_url, do: nil

  @impl true
  def fetch(%{config: %{"url" => url, "type" => type}}, _cursor, _now) do
    type = Enum.find(Indicator.types(), &(Atom.to_string(&1) == type))

    with {:ok, response} <- HTTP.request(url: url, into: :self),
         do: {:ok, response.body |> lines() |> Stream.map(&{type, &1}), nil}
  end

  @impl true
  def to_reports({type, line}), do: [%{type: type, value: line, raw: %{"line" => line}}]

  # A line may be split between chunks. One that never ends is cut, and then rejected as invalid.
  defp lines(chunks) do
    chunks
    |> Stream.concat([:eof])
    |> Stream.transform("", fn
      :eof, rest ->
        {[rest], ""}

      chunk, rest ->
        {lines, [rest]} = (rest <> chunk) |> String.split("\n") |> Enum.split(-1)
        {lines, binary_slice(rest, 0, @max_line)}
    end)
    |> Stream.map(&(&1 |> String.split(["#", ";"], parts: 2) |> hd() |> String.trim()))
    |> Stream.reject(&(&1 == ""))
  end
end
