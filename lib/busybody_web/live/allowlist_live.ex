defmodule BusybodyWeb.AllowlistLive do
  @moduledoc "What never goes on a blocklist."

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents, only: [refusal_text: 1]
  import BusybodyWeb.IndicatorComponents

  alias Busybody.Accounts.{Scope, User}
  alias Busybody.{Allowlist, Extractor}

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <nav class="mb-6">
        <.link navigate={~p"/blocklists"} class="text-blue-700 hover:underline">Blocklists</.link>
      </nav>
      <.header>
        Never block
        <:subtitle>
          Nothing here goes on any blocklist, whatever the sources say. Add your own public addresses,
          your domains and the services you depend on. A domain covers its subdomains, and a network
          that overlaps an address is left out too.
        </:subtitle>
      </.header>

      <p :if={!Scope.admin?(@current_scope)} id="admins-only" class="mb-4 text-gray-600">
        Only admins can change this list.
      </p>
      <.form
        :if={Scope.admin?(@current_scope)}
        for={@form}
        id="allowlist-form"
        phx-submit="add"
        class="mb-4 flex flex-wrap items-start gap-3"
      >
        <div class="grow">
          <.input
            field={@form[:text]}
            aria-label="Values"
            placeholder="IPs, networks or domains"
            autocomplete="off"
            class="font-mono"
            required
          />
        </div>
        <.input
          field={@form[:name]}
          aria-label="Name"
          placeholder="Our office"
          maxlength="100"
          required
        />
        <.button variant="primary" phx-disable-with="Adding…">Add</.button>
      </.form>

      <p :if={@empty?} id="no-entries" class="text-gray-600">You have not added anything yet.</p>
      <.table :if={!@empty?} id="allowlist" rows={@streams.entries}>
        <:col :let={entry} label="Name">{entry.name}</:col>
        <:col :let={entry} label="Value">
          <.indicator_value of={entry} />
        </:col>
        <:col :let={entry} label="Type">{type_label(entry.type)}</:col>
        <:col :let={entry} label="">
          <button
            :if={Scope.admin?(@current_scope)}
            type="button"
            phx-click="remove"
            phx-value-id={entry.id}
            phx-disable-with="Removing…"
            class="cursor-pointer text-blue-700 hover:underline"
          >
            Remove
          </button>
        </:col>
      </.table>

      <section :if={@presets != []} id="presets" class="mt-10">
        <h2 class="text-xl font-semibold">Built in</h2>
        <p class="mt-1 text-gray-600">
          {Enum.map_join(@presets, ", ", fn {name, count} -> "#{name} (#{count})" end)}.
        </p>
      </section>
    </Layouts.app>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     socket
     |> assign(page_title: "Never block", presets: Allowlist.count_presets())
     |> load()}
  end

  defp load(socket) do
    entries = Allowlist.list_added()

    socket
    |> assign(empty?: entries == [], form: empty_form(%{"text" => "", "name" => ""}, "entry"))
    |> stream(:entries, entries, reset: true)
  end

  @impl true
  def handle_event(
        "add",
        %{"entry" => %{"text" => text, "name" => name}},
        %{assigns: %{current_scope: %Scope{user: %User{role: :admin}} = scope}} = socket
      ) do
    case {Extractor.extract(text, Extractor.timeout()), String.trim(name)} do
      {{:error, reason}, _name} ->
        {:noreply, put_flash(socket, :error, refusal_text(reason))}

      {{:ok, []}, _name} ->
        {:noreply, put_flash(socket, :error, "No indicator found in this text.")}

      {{:ok, _matches}, ""} ->
        {:noreply, put_flash(socket, :error, "Give it a name, so others know why it is here.")}

      {{:ok, matches}, name} ->
        case Allowlist.add(scope, matches, name) do
          :ok ->
            {:noreply, socket |> clear_flash() |> load()}

          {:error, :name} ->
            {:noreply, put_flash(socket, :error, "Give it a shorter, plain name.")}

          {:error, refusal} ->
            {:noreply, put_flash(socket, :error, refusal_text(refusal))}
        end
    end
  end

  def handle_event("remove", %{"id" => id}, socket) do
    :ok = Allowlist.remove(socket.assigns.current_scope, id)
    {:noreply, load(socket)}
  end
end
