defmodule BusybodyWeb.SourceComponents do
  @moduledoc "How the Sources pages show runs and connection tests."

  use BusybodyWeb, :html

  import BusybodyWeb.IndicatorComponents, only: [count: 2]

  alias Busybody.Sources
  alias Busybody.Sources.{Connector, Source}
  alias Busybody.Sources.Connectors.Taxii

  @doc "What kind of feed a source reads."
  @spec kind(Source.t()) :: String.t()
  def kind(%Source{connector: connector}), do: Connector.module(connector).kind()

  @doc "How often a source is fetched, such as \"1 hour\"."
  @spec every(pos_integer()) :: String.t()
  def every(minutes) when rem(minutes, 1_440) == 0, do: count(div(minutes, 1_440), "day")
  def every(minutes) when rem(minutes, 60) == 0, do: count(div(minutes, 60), "hour")
  def every(minutes), do: count(minutes, "minute")

  @doc """
  Why a run of `source` failed. A TAXII page too small for the objects of one added date shows
  the source's page limit beside it.
  """
  @spec run_failure(Source.t(), map()) :: String.t()
  def run_failure(
        %Source{} = source,
        %{"reason" => "taxii", "detail" => "more objects share one added date" <> _} = error
      ),
      do: failure(error) <> " Page limit: #{Taxii.page_limit(source.config)}."

  def run_failure(%Source{}, error), do: failure(error)

  @doc "Why a fetch or a connection test failed, from the error it stored. Server text is cut."
  @spec failure(map()) :: String.t()
  def failure(%{"reason" => "http_status", "detail" => code}) when code in [401, 403],
    do: "#{code}, check the credentials"

  def failure(%{"reason" => "http_status", "detail" => code}), do: "HTTP #{code}"

  def failure(%{"reason" => "unexpected_response"}),
    do: "the answer is not what the API documents"

  def failure(%{"reason" => "not_https"}), do: "refused: not HTTPS"

  def failure(%{"reason" => "http_with_secret"}),
    do: "refused: a source with a secret can't allow plain http"

  def failure(%{"reason" => "internal_address"}), do: "refused: internal address"
  def failure(%{"reason" => "too_large"}), do: "the feed is too large"
  def failure(%{"reason" => "compressed_reply"}), do: "the server sent a compressed reply"
  def failure(%{"reason" => "compressed_file"}), do: "compressed files aren't supported"
  def failure(%{"reason" => "no_record_read"}), do: "no record could be read"
  def failure(%{"reason" => "interrupted"}), do: "the run was cut short"
  def failure(%{"reason" => "rate_limited"}), do: "rate limited: try again later"
  def failure(%{"reason" => "missing_key"}), do: "the credentials are not set"

  def failure(%{"reason" => "unreachable", "detail" => detail}),
    do: "unreachable: " <> excerpt(detail)

  def failure(%{"reason" => "crashed", "detail" => exception}),
    do: "an error in busybody itself, #{exception}"

  def failure(%{"reason" => "taxii", "detail" => detail}), do: excerpt(detail)
  def failure(%{"reason" => reason}), do: excerpt(reason)

  @doc "Text from a server, cut to 200 characters. HEEx escapes it."
  @spec excerpt(String.t()) :: String.t()
  def excerpt(text), do: String.slice(text, 0, 200)

  @doc """
  The result of a TAXII connection test. Every value from the server is text, never a link. A
  button puts a URL in the form and tests again; one on another host than `url` says so.
  """
  attr :result, :any, required: true
  attr :url, :string, default: nil

  def connection_test(%{result: {:ok, %{api_root: root, collections: collections}}} = assigns) do
    assigns = assign(assigns, root: root, collections: collections)

    ~H"""
    <div id="connection-test" class="mt-4 rounded-xl border border-green-200 bg-green-50 p-5">
      <p>
        Connected. The API root that will be used: <span class="font-mono">{excerpt(@root)}</span>
      </p>
      <p :if={@collections == []} class="mt-2">It lists no collections.</p>
      <ul :if={@collections != []} class="mt-3 space-y-2">
        <li :for={collection <- @collections} class="flex items-center justify-between gap-3">
          <span>
            {excerpt(collection.title)}
            <span class="font-mono text-sm">{excerpt(collection.id)}</span>
            <span :if={!collection.can_read} class="text-sm text-gray-600">(can't be read)</span>
          </span>
          <.button type="button" phx-click="use_collection" phx-value-id={collection.id}>
            Use this collection
          </.button>
        </li>
      </ul>
    </div>
    """
  end

  def connection_test(%{result: {:error, {:choose_api_root, []}}} = assigns) do
    ~H"""
    <p id="connection-test" class="mt-4 text-red-700">
      This server lists no API roots. Paste an API root URL instead.
    </p>
    """
  end

  def connection_test(%{result: {:error, {:choose_api_root, urls}}} = assigns) do
    assigns = assign(assigns, urls: urls)

    ~H"""
    <div id="connection-test" class="mt-4">
      <p>This server lists API roots but names no default. Pick one:</p>
      <.use_url :for={root <- @urls} url={root} current={@url} />
    </div>
    """
  end

  def connection_test(%{result: {:error, {:api_root_elsewhere, root}}} = assigns) do
    assigns = assign(assigns, root: root)

    ~H"""
    <div id="connection-test" class="mt-4">
      <p>
        The server's default API root is on another host, <span class="font-mono">{excerpt(@root)}</span>.
        Your credentials were not sent there.
      </p>
      <.use_url url={@root} current={@url} />
    </div>
    """
  end

  def connection_test(%{result: {:error, reason}} = assigns) do
    assigns = assign(assigns, text: reason |> Sources.error() |> failure() |> sentence())

    ~H"""
    <p id="connection-test" class="mt-4 text-red-700">{@text}</p>
    """
  end

  attr :url, :string, required: true
  attr :current, :string, default: nil

  defp use_url(assigns) do
    assigns =
      assign(assigns, elsewhere?: Source.host(assigns.url) != Source.host(assigns.current))

    ~H"""
    <div class="mt-2 flex items-center gap-3">
      <.button type="button" phx-click="use_url" phx-value-url={@url}>
        Use <span class="font-mono">{excerpt(@url)}</span>
      </.button>
      <span :if={@elsewhere?} class="text-sm text-amber-800">
        on another host: your credentials will be sent there
      </span>
    </div>
    """
  end

  defp sentence(<<first::utf8, rest::binary>>), do: String.upcase(<<first::utf8>>) <> rest <> "."
end
