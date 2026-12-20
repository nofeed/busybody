defmodule BusybodyWeb.BlocklistLive.Index do
  @moduledoc "The blocklists, what is on them and who fetches them."

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents

  alias Busybody.Blocklists

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        Blocklists
        <:subtitle>
          Each blocklist is a saved filter. Expired indicators drop off by themselves.
        </:subtitle>
        <:actions>
          <.button id="allowlist" navigate={~p"/allowlist"}>Never block…</.button>
          <.button id="new-blocklist" variant="primary" navigate={~p"/blocklists/new"}>
            New blocklist
          </.button>
        </:actions>
      </.header>

      <p :if={@empty?} id="no-blocklists" class="text-gray-600">
        There are no blocklists yet. Make one, and give its address to your firewall.
      </p>

      <.table :if={!@empty?} id="blocklists" rows={@streams.blocklists}>
        <:col :let={row} label="Blocklist">
          <.link
            navigate={~p"/blocklists/#{row.blocklist}"}
            class="font-semibold text-blue-700 hover:underline"
          >
            {row.blocklist.name}
          </.link>
        </:col>
        <:col :let={row} label="Filter">{filter_summary(row.blocklist)}</:col>
        <:col :let={row} label="Entries">{row.count}</:col>
        <:col :let={row} label="Pulled by">
          <.last_pull id={"pulled-#{row.blocklist.id}"} pulls={row.blocklist.pulls} />
        </:col>
        <:col :let={row} label="Address">
          <div class="flex items-center gap-3">
            <span class="font-mono text-sm">{feed_path(row.blocklist, :txt)}</span>
            <.copy_button id={"copy-#{row.blocklist.id}"} text={feed_url(row.blocklist, :txt)}>
              Copy URL
            </.copy_button>
          </div>
        </:col>
      </.table>
    </Layouts.app>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    now = DateTime.utc_now()

    rows =
      for blocklist <- Blocklists.list(socket.assigns.current_scope),
          do: %{blocklist: blocklist, count: Blocklists.count(blocklist, now)}

    {:ok,
     socket
     |> assign(page_title: "Blocklists", empty?: rows == [])
     |> stream_configure(:blocklists, dom_id: &"blocklist-#{&1.blocklist.id}")
     |> stream(:blocklists, rows)}
  end
end
