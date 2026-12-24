defmodule BusybodyWeb.SourceLive.Index do
  @moduledoc "The feeds busybody reads: how each is doing, and turning them on, off or fetching now."

  use BusybodyWeb, :live_view

  import BusybodyWeb.IndicatorComponents, only: [count: 2]

  alias Busybody.Sources
  alias Busybody.Sources.{Connector, Source}

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        Sources
        <:subtitle>
          The feeds busybody reads. Each run adds what is new and refreshes what busybody already knows.
        </:subtitle>
        <:actions>
          <.button id="add-list" navigate={~p"/sources/new/generic_list"}>Add list</.button>
          <.button id="add-taxii" variant="primary" navigate={~p"/sources/new/taxii"}>
            Add TAXII server
          </.button>
        </:actions>
      </.header>

      <section
        :if={@terms}
        id="terms"
        class="mb-6 rounded-xl border border-amber-200 bg-amber-50 p-6"
      >
        <h2 class="text-lg font-semibold">Terms of {@terms.name}</h2>
        <p class="mt-1 text-gray-700">
          Read them before you turn this source on:
          <a
            href={@terms.url}
            target="_blank"
            rel="noopener noreferrer"
            class="text-blue-700 underline"
          >
            {@terms.url}
          </a>
        </p>
        <div class="mt-4 flex gap-3">
          <.button
            id="accept-terms"
            variant="primary"
            phx-click="accept_terms"
            phx-value-id={@terms.id}
            phx-disable-with="Saving…"
          >
            I accept the terms
          </.button>
          <.button id="cancel-terms" phx-click="cancel_terms">Cancel</.button>
        </div>
      </section>

      <.table id="sources" rows={@streams.sources}>
        <:col :let={row} label="Source">
          <span class="font-semibold">{row.source.name}</span>
        </:col>
        <:col :let={row} label="Kind">{kind(row.source)}</:col>
        <:col :let={row} label="Every">{every(row.source.interval_minutes)}</:col>
        <:col :let={row} label="Last run">
          <.local_time
            :if={row.last_run}
            id={"last-run-#{row.source.id}"}
            at={row.last_run.started_at}
            format="ago"
          />
          <span :if={!row.last_run} class="text-gray-500">Never</span>
        </:col>
        <:col :let={row} label="New today">{row.new_today}</:col>
        <:col :let={row} label="Status">
          <.status id={"status-#{row.source.id}"} status={row.status} />
        </:col>
        <:col :let={row} label="">
          <div class="flex justify-end gap-2">
            <.button id={"edit-#{row.source.id}"} navigate={~p"/sources/#{row.source}/edit"}>
              Edit
            </.button>
            <.button
              :if={row.source.enabled}
              id={"run-#{row.source.id}"}
              phx-click="run_now"
              phx-value-id={row.source.id}
              phx-disable-with="Queuing…"
            >
              Run now
            </.button>
            <.button
              :if={row.source.enabled}
              id={"disable-#{row.source.id}"}
              phx-click="disable"
              phx-value-id={row.source.id}
              phx-disable-with="Turning off…"
            >
              Disable
            </.button>
            <.button
              :if={!row.source.enabled and terms_pending?(row.source)}
              id={"terms-#{row.source.id}"}
              phx-click="show_terms"
              phx-value-id={row.source.id}
            >
              Accept terms…
            </.button>
            <.button
              :if={!row.source.enabled and !terms_pending?(row.source)}
              id={"enable-#{row.source.id}"}
              phx-click="enable"
              phx-value-id={row.source.id}
              phx-disable-with="Turning on…"
            >
              Enable
            </.button>
          </div>
        </:col>
      </.table>
    </Layouts.app>
    """
  end

  attr :id, :string, required: true
  attr :status, :any, required: true

  defp status(%{status: {:rate_limited, _until}} = assigns) do
    ~H"""
    <span id={@id}>
      <.badge kind={:suspicious}>
        Rate limited, retry <.local_time id={"#{@id}-retry"} at={elem(@status, 1)} format="time" />
      </.badge>
    </span>
    """
  end

  defp status(assigns) do
    assigns =
      assign(assigns, kind: status_kind(assigns.status), text: status_text(assigns.status))

    ~H"""
    <span id={@id}><.badge kind={@kind}>{@text}</.badge></span>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     socket
     |> assign(page_title: "Sources", terms: nil)
     |> stream_configure(:sources, dom_id: &"source-#{&1.source.id}")
     |> load()}
  end

  @impl true
  def handle_event("run_now", %{"id" => id}, socket) do
    socket.assigns.current_scope
    |> Sources.run_now(String.to_integer(id))
    |> done(socket, "Fetching now.")
  end

  def handle_event("disable", %{"id" => id}, socket) do
    socket.assigns.current_scope
    |> Sources.disable(String.to_integer(id))
    |> done(socket, "The source is off.")
  end

  def handle_event("enable", %{"id" => id}, socket) do
    socket.assigns.current_scope
    |> Sources.enable(String.to_integer(id))
    |> done(socket, "The source is on.")
  end

  def handle_event("show_terms", %{"id" => id}, socket) do
    case Sources.get(String.to_integer(id)) do
      %Source{} = source ->
        url = Connector.module(source.connector).terms_url()
        {:noreply, assign(socket, terms: %{id: source.id, name: source.name, url: url})}

      nil ->
        done({:error, :not_found}, socket, nil)
    end
  end

  def handle_event("cancel_terms", _params, socket), do: {:noreply, assign(socket, terms: nil)}

  def handle_event("accept_terms", %{"id" => id}, socket) do
    socket.assigns.current_scope
    |> Sources.accept_terms(String.to_integer(id), DateTime.utc_now())
    |> done(assign(socket, terms: nil), "Terms accepted. You can now enable the source.")
  end

  defp done(:ok, socket, message), do: {:noreply, socket |> put_flash(:info, message) |> load()}

  defp done({:error, reason}, socket, _message),
    do: {:noreply, socket |> put_flash(:error, error_text(reason)) |> load()}

  defp load(socket) do
    rows = Sources.overview(socket.assigns.current_scope, DateTime.utc_now())
    stream(socket, :sources, rows, reset: true)
  end

  defp error_text(:not_found), do: "That source is gone."
  defp error_text(:terms_not_accepted), do: "Accept the terms of this source first."
  defp error_text(:disabled), do: "Enable the source first."
  defp error_text(:already_queued), do: "A fetch of this source is already queued or running."

  defp terms_pending?(%Source{} = source),
    do: !source.terms_accepted_at and Connector.module(source.connector).terms_url() != nil

  defp kind(%Source{connector: connector}), do: Connector.module(connector).kind()

  defp every(minutes) when rem(minutes, 1_440) == 0, do: count(div(minutes, 1_440), "day")
  defp every(minutes) when rem(minutes, 60) == 0, do: count(div(minutes, 60), "hour")
  defp every(minutes), do: count(minutes, "minute")

  defp status_kind(:working), do: :good
  defp status_kind(status) when status in [:running, :disabled, :not_run], do: :unknown
  defp status_kind(_status), do: :malicious

  defp status_text(:working), do: "Working"
  defp status_text(:running), do: "Running"
  defp status_text(:disabled), do: "Disabled"
  defp status_text(:not_run), do: "Not run yet"
  defp status_text(:needs_key), do: "Needs key: no current key reads its secret"
  defp status_text(:needs_auth_key), do: "Needs an Auth-Key"
  defp status_text({:failed, error}), do: "Failed: " <> failure(error)

  # Text from a server is cut to 200 characters; HEEx escapes it.
  defp failure(%{"reason" => "http_status", "detail" => code}) when code in [401, 403],
    do: "#{code}, check the credentials"

  defp failure(%{"reason" => "http_status", "detail" => code}), do: "HTTP #{code}"

  defp failure(%{"reason" => "unexpected_response"}),
    do: "the answer is not what the API documents"

  defp failure(%{"reason" => "not_https"}), do: "refused: not HTTPS"
  defp failure(%{"reason" => "internal_address"}), do: "refused: internal address"
  defp failure(%{"reason" => "too_large"}), do: "the feed is too large"
  defp failure(%{"reason" => "interrupted"}), do: "the run was cut short"

  defp failure(%{"reason" => "unreachable", "detail" => detail}),
    do: "unreachable: " <> excerpt(detail)

  defp failure(%{"reason" => "taxii", "detail" => detail}), do: excerpt(detail)
  defp failure(%{"reason" => reason}), do: excerpt(reason)

  defp excerpt(text), do: String.slice(text, 0, 200)
end
