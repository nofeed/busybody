defmodule BusybodyWeb.SourceLive.Index do
  @moduledoc "The feeds busybody reads: how each is doing, and turning them on, off or fetching now."

  use BusybodyWeb, :live_view

  import BusybodyWeb.IndicatorComponents, only: [count: 2]
  import BusybodyWeb.SourceComponents

  alias Busybody.Blocklists.Effects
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

      <.question :if={@terms} id="terms" title={"Terms of #{@terms.name}"}>
        <p class="mt-1 text-gray-700">
          Read them before you turn this source on: <.outside url={@terms.url} />
        </p>
        <p id="terms-notice" class="mt-3 text-gray-700">
          {@terms.notice} <.outside url={@terms.notice_url} />
        </p>
        <div class="mt-4 flex gap-3">
          <.button
            id="accept-terms"
            variant="primary"
            phx-click="accept_terms"
            phx-disable-with="Saving…"
          >
            I accept the terms
          </.button>
          <.button id="cancel-terms" phx-click="cancel_terms">Cancel</.button>
        </div>
      </.question>

      <.question
        :if={@shrunk}
        id="shrunk"
        title={"Accept the smaller list of #{@shrunk.source.name}?"}
      >
        <p class="mt-1 text-gray-700">
          The last read had {@shrunk.run.shrunk_to} values, and {@shrunk.run.shrunk_from} counted before
          it. That can be a mistake of the feed, so nothing was taken off. If you accept it, the values that the next read doesn't have either stop counting, and leave
          your blocklists unless another source or a person keeps them there.
        </p>
        <div class="mt-4 flex gap-3">
          <.button
            id="accept-shrunk"
            variant="primary"
            phx-click="accept_shrunk"
            phx-disable-with="Saving…"
          >
            Accept the smaller list
          </.button>
          <.button id="cancel-shrunk" phx-click="cancel_shrunk">Cancel</.button>
        </div>
      </.question>

      <.question
        :if={@withdraw}
        id="withdraw"
        title={"Withdraw everything #{@withdraw.name} reported?"}
      >
        <p class="mt-1 text-gray-700">
          The source is turned off, and nothing it ever reported counts any more: not in scores, not in
          searches and not on blocklists. Values that another source reports, or that somebody added to
          a blocklist, stay, unless the list asks for more providers than are left. "Restore" brings
          everything back.
        </p>
        <ul id="withdraw-effects" class="mt-3">
          <li :for={%{blocklist: blocklist, size: size, values: values} <- @effects}>
            {blocklist.name}: at least {values} of {count(size, "value")} leave.
            <span :if={values >= size} class="font-semibold">The list will be empty.</span>
          </li>
        </ul>
        <.form for={@withdraw_form} id="withdraw-form" phx-submit="withdraw" class="mt-4">
          <.input
            field={@withdraw_form[:reason]}
            label="Why? This goes in the audit log."
            maxlength="500"
            required
          />
          <div class="mt-4 flex gap-3">
            <.button id="confirm-withdraw" variant="primary" phx-disable-with="Withdrawing…">
              Withdraw
            </.button>
            <.button id="cancel-withdraw" type="button" phx-click="cancel_withdraw">Cancel</.button>
          </div>
        </.form>
      </.question>

      <.question :if={@restore} id="restore" title={"Restore everything #{@restore.name} reported?"}>
        <p class="mt-1 text-gray-700">
          All its reports count again, and their values come back on the blocklists at once, however
          many they are. The source stays off until you enable it.
        </p>
        <ul id="restore-effects" class="mt-3">
          <li :for={%{blocklist: blocklist, size: size, values: values} <- @effects}>
            {blocklist.name}: about {values} come back. It has {size} now.
          </li>
        </ul>
        <div class="mt-4 flex gap-3">
          <.button
            id="confirm-restore"
            variant="primary"
            phx-click="restore"
            phx-disable-with="Restoring…"
          >
            Restore
          </.button>
          <.button id="cancel-restore" phx-click="cancel_restore">Cancel</.button>
        </div>
      </.question>

      <.table id="sources" rows={@streams.sources}>
        <:col :let={row} label="Source">
          <.link
            navigate={~p"/sources/#{row.source}"}
            class="font-semibold text-blue-700 hover:underline"
          >
            {row.source.name}
          </.link>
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
        <:col :let={row} label="Values">{row.values}</:col>
        <:col :let={row} label="New today (UTC)">{row.new_today}</:col>
        <:col :let={row} label="Status">
          <.status id={"status-#{row.source.id}"} status={row.status} />
          <p
            :if={row.recalculating?}
            id={"recalculating-#{row.source.id}"}
            class="text-sm text-gray-600"
          >
            Recalculating scores
          </p>
          <.button
            :if={match?({:shrunk, _run}, row.status)}
            id={"shrunk-#{row.source.id}"}
            phx-click="show_shrunk"
            phx-value-id={row.source.id}
          >
            Accept smaller list…
          </.button>
        </:col>
        <:col :let={row} label="">
          <div class="flex min-w-56 flex-wrap justify-end gap-2">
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
              :if={row.source.withdrawn_at == nil}
              id={"withdraw-#{row.source.id}"}
              phx-click="show_withdraw"
              phx-value-id={row.source.id}
            >
              Withdraw…
            </.button>
            <.button
              :if={row.source.withdrawn_at}
              id={"restore-#{row.source.id}"}
              phx-click="show_restore"
              phx-value-id={row.source.id}
            >
              Restore…
            </.button>
            <.button
              :if={can_enable?(row.source) and terms_pending?(row.source)}
              id={"terms-#{row.source.id}"}
              phx-click="show_terms"
              phx-value-id={row.source.id}
            >
              Accept terms…
            </.button>
            <.button
              :if={can_enable?(row.source) and !terms_pending?(row.source)}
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
  attr :title, :string, required: true
  slot :inner_block, required: true

  defp question(assigns) do
    ~H"""
    <section id={@id} class="mb-6 rounded-xl border border-amber-200 bg-amber-50 p-6">
      <h2 class="text-lg font-semibold">{@title}</h2>
      {render_slot(@inner_block)}
    </section>
    """
  end

  attr :url, :string, required: true

  defp outside(assigns) do
    ~H"""
    <a href={@url} target="_blank" rel="noopener noreferrer" class="text-blue-700 underline">{@url}</a>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     socket
     |> assign(
       page_title: "Sources",
       terms: nil,
       shrunk: nil,
       withdraw: nil,
       restore: nil,
       effects: []
     )
     |> assign(withdraw_form: to_form(%{"reason" => ""}, as: :withdraw))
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
        terms = Connector.module(source.connector).terms()
        terms = terms && Map.merge(terms, %{id: source.id, name: source.name})
        {:noreply, assign(socket, terms: terms)}

      nil ->
        done({:error, :not_found}, socket, nil)
    end
  end

  def handle_event("cancel_terms", _params, socket), do: {:noreply, assign(socket, terms: nil)}

  def handle_event("accept_terms", _params, %{assigns: %{terms: nil}} = socket),
    do: {:noreply, socket}

  def handle_event("accept_terms", _params, socket) do
    socket.assigns.current_scope
    |> Sources.accept_terms(socket.assigns.terms.id, DateTime.utc_now())
    |> done(assign(socket, terms: nil), "Terms accepted. You can now enable the source.")
  end

  def handle_event("show_withdraw", %{"id" => id}, socket),
    do: ask(socket, :withdraw, &Effects.withdrawal/2, id)

  def handle_event("show_restore", %{"id" => id}, socket),
    do: ask(socket, :restore, &Effects.restoring/2, id)

  def handle_event("cancel_restore", _params, socket),
    do: {:noreply, assign(socket, restore: nil)}

  def handle_event("restore", _params, %{assigns: %{restore: nil}} = socket),
    do: {:noreply, socket}

  def handle_event("cancel_withdraw", _params, socket),
    do: {:noreply, assign(socket, withdraw: nil)}

  def handle_event("withdraw", _params, %{assigns: %{withdraw: nil}} = socket),
    do: {:noreply, socket}

  def handle_event("withdraw", %{"withdraw" => %{"reason" => reason}}, socket) do
    socket.assigns.current_scope
    |> Sources.withdraw(socket.assigns.withdraw.id, reason, DateTime.utc_now())
    |> done(assign(socket, withdraw: nil), "The source is withdrawn.")
  end

  def handle_event("restore", _params, socket) do
    socket.assigns.current_scope
    |> Sources.restore(socket.assigns.restore.id)
    |> done(assign(socket, restore: nil), "The source is restored. Enable it to read it again.")
  end

  def handle_event("show_shrunk", %{"id" => id}, socket) do
    shrunk =
      Enum.find_value(overview(socket), fn
        %{status: {:shrunk, run}, source: source} ->
          if to_string(source.id) == id, do: %{run: run, source: source}

        _row ->
          nil
      end)

    if shrunk,
      do: {:noreply, assign(socket, shrunk: shrunk)},
      else: done({:error, :changed}, socket, nil)
  end

  def handle_event("cancel_shrunk", _params, socket), do: {:noreply, assign(socket, shrunk: nil)}

  def handle_event("accept_shrunk", _params, %{assigns: %{shrunk: nil}} = socket),
    do: {:noreply, socket}

  def handle_event("accept_shrunk", _params, socket) do
    %{source: source, run: run} = socket.assigns.shrunk

    socket.assigns.current_scope
    |> Sources.accept_shrunk(source.id, run.id)
    |> done(
      assign(socket, shrunk: nil),
      "Accepted. The next read takes off what it doesn't have."
    )
  end

  defp ask(socket, question, effects, id) do
    case Sources.get(String.to_integer(id)) do
      %Source{} = source ->
        effects = effects.(source.id, DateTime.utc_now())
        {:noreply, socket |> assign(effects: effects) |> assign(question, source)}

      nil ->
        done({:error, :not_found}, socket, nil)
    end
  end

  defp done(:ok, socket, message), do: {:noreply, socket |> put_flash(:info, message) |> load()}

  defp done({:error, reason}, socket, _message),
    do: {:noreply, socket |> put_flash(:error, error_text(reason)) |> load()}

  defp load(socket), do: stream(socket, :sources, overview(socket), reset: true)

  defp overview(socket), do: Sources.overview(socket.assigns.current_scope, DateTime.utc_now())

  defp error_text(:not_found), do: "That source is gone."
  defp error_text(:terms_not_accepted), do: "Accept the terms of this source first."
  defp error_text(:withdrawn), do: "Restore the source first."
  defp error_text(:no_reason), do: "Not withdrawn: write a reason of at most 500 characters."
  defp error_text(:changed), do: "This source changed since. Look at its new state first."
  defp error_text(:disabled), do: "Enable the source first."
  defp error_text(:already_queued), do: "A fetch of this source is already queued or running."

  defp can_enable?(%Source{} = source), do: !source.enabled and source.withdrawn_at == nil

  defp terms_pending?(%Source{} = source),
    do: !source.terms_accepted_at and Connector.module(source.connector).terms() != nil
end
