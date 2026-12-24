defmodule Busybody.Sources.Connectors.GenericList do
  @moduledoc """
  A text file with one indicator per line. `#` and `;` start a comment.

  The file is read as it downloads.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Intel.Normalise
  alias Busybody.Sources.{Connector, HTTP}

  @max_line 4_096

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
  def terms_url, do: nil

  @impl true
  def fetch(%{config: %{"url" => url, "type" => type} = config}, _cursor, _now) do
    type = Enum.find(Normalise.types(), &(Atom.to_string(&1) == type))
    schemes = if config["allow_http"] == true, do: ["https", "http"], else: ["https"]

    with {:ok, chunks} <- HTTP.request(url: url, schemes: schemes),
         do: {:ok, chunks |> lines() |> Stream.map(&{type, &1}) |> Connector.items(nil)}
  end

  @impl true
  def to_reports({type, line}), do: {:ok, [%{type: type, value: line, raw: %{"line" => line}}]}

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
