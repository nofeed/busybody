defmodule BusybodyWeb.BlocklistLive.Show do
  @moduledoc """
  Makes, shows and changes one blocklist.

  These are one LiveView because a new token is shown once: it stays in the memory of this process,
  and never passes through an address or a cookie.
  """

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents
  import BusybodyWeb.IndicatorComponents

  alias Busybody.Accounts.Scope
  alias Busybody.{Blocklists, Extractor}
  alias Busybody.Blocklists.Blocklist
  alias Busybody.Intel.{Normalise, TLP}

  @max_entries 1_000

  @impl true
  def render(%{live_action: :show} = assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.breadcrumb />
      <.header>
        {@blocklist.name}
        <:subtitle>{filter_summary(@blocklist)}</:subtitle>
        <:actions>
          <.button id="edit" patch={~p"/blocklists/#{@blocklist}/edit"}>Edit</.button>
          <.button
            :if={Scope.admin?(@current_scope)}
            id="delete"
            phx-click="delete"
            data-confirm="Delete this blocklist? Firewalls that use it will stop getting it."
          >
            Delete
          </.button>
        </:actions>
      </.header>

      <section
        :if={@token}
        id="new-token"
        class="mb-8 rounded-xl border border-blue-200 bg-blue-50 p-6"
      >
        <h2 class="text-lg font-semibold">Copy this address now</h2>
        <p class="mt-1 text-gray-700">
          It holds the secret token of the blocklist, which is not shown again. Give it to your firewall.
        </p>
        <div class="mt-4 flex flex-wrap items-center gap-3">
          <code id="token-url" class="break-all rounded bg-white px-3 py-2 font-mono text-sm">{feed_url(
            @blocklist,
            :txt,
            %{token: @token}
          )}</code>
          <.copy_button id="copy-token-url" text={feed_url(@blocklist, :txt, %{token: @token})}>
            Copy URL
          </.copy_button>
        </div>
      </section>

      <div class="grid gap-6 lg:grid-cols-2">
        <section class="rounded-xl border border-gray-200 bg-white p-6">
          <h2 class="text-lg font-semibold">Address</h2>
          <dl class="mt-4 space-y-4">
            <div :for={{format, label} <- [txt: "Plain text, one value per line", csv: "CSV"]}>
              <dt class="text-sm text-gray-600">{label}</dt>
              <dd class="mt-1 flex items-center gap-3">
                <span class="break-all font-mono text-sm">{feed_path(@blocklist, format)}</span>
                <.copy_button id={"copy-#{format}"} text={feed_url(@blocklist, format)}>
                  Copy URL
                </.copy_button>
              </dd>
            </div>
          </dl>
          <p class="mt-4 text-sm text-gray-600">
            Add <code class="font-mono">?token=…</code>
            to the address, or send the header <code class="font-mono">Authorization: Bearer …</code>.
            If you no longer have the token, an admin can make a new one.
          </p>
          <.button
            :if={Scope.admin?(@current_scope)}
            id="rotate-token"
            phx-click="rotate_token"
            phx-disable-with="Making…"
            data-confirm="Make a new token? The old one stops working at once."
            class="mt-4"
          >
            New token
          </.button>
        </section>

        <section class="rounded-xl border border-gray-200 bg-white p-6">
          <h2 class="text-lg font-semibold">Use</h2>
          <p class="mt-4"><span id="count" class="text-3xl font-bold">{@count}</span> entries now</p>
          <h3 class="mt-6 text-sm text-gray-600">Pulled by</h3>
          <p :if={@blocklist.pulls == []} class="mt-1">Nobody yet</p>
          <ul id="pulls" class="mt-1 space-y-1">
            <li :for={pull <- @blocklist.pulls} id={"pull-#{pull.id}"} class="break-all">
              {pull.user_agent} · {pull.ip} ·
              <.local_time id={"pulled-#{pull.id}"} at={pull.pulled_at} format="ago" />
            </li>
          </ul>
        </section>
      </div>

      <section class="mt-10">
        <h2 class="text-xl font-semibold">Always and never</h2>
        <p class="mt-1 mb-4 text-gray-600">
          Values here win over the filter. A network that overlaps a “never” address is left out too, so
          put the addresses you depend on there.
        </p>
        <.form
          for={@entry_form}
          id="entry-form"
          phx-submit="add_entries"
          class="flex flex-wrap items-start gap-3"
        >
          <div class="grow">
            <.input
              field={@entry_form[:text]}
              aria-label="Values"
              placeholder="IPs, networks, domains, URLs or hashes"
              autocomplete="off"
              class="font-mono"
              required
            />
          </div>
          <.input
            field={@entry_form[:kind]}
            type="select"
            aria-label="Rule"
            options={[{"Never on the list", "exclude"}, {"Always on the list", "include"}]}
          />
          <.button phx-disable-with="Adding…">Add</.button>
        </.form>
        <p
          :if={length(@blocklist.entries) > length(@entries)}
          id="entries-cut"
          class="my-3 text-gray-600"
        >
          Showing the first {length(@entries)} of {length(@blocklist.entries)}.
        </p>
        <.table :if={@entries != []} id="entries" rows={@entries} row_id={&"entry-#{&1.id}"}>
          <:col :let={entry} label="Value">
            <.indicator_value of={entry} />
            <p :if={refusal = @unserved[{entry.type, entry.value}]} class="text-sm text-red-700">
              Not served: {refusal_text(refusal)}
            </p>
          </:col>
          <:col :let={entry} label="Type">{type_label(entry.type)}</:col>
          <:col :let={entry} label="Rule">
            {if entry.kind == :include, do: "Always", else: "Never"}
          </:col>
          <:col :let={entry} label="">
            <button
              type="button"
              phx-click="delete_entry"
              phx-value-id={entry.id}
              phx-disable-with="Removing…"
              class="cursor-pointer text-blue-700 hover:underline"
            >
              Remove
            </button>
          </:col>
        </.table>
      </section>
    </Layouts.app>
    """
  end

  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.breadcrumb />
      <.header>{@page_title}</.header>
      <.form
        for={@form}
        id="blocklist-form"
        phx-change="validate"
        phx-submit="save"
        class="max-w-2xl rounded-xl border border-gray-200 bg-white p-6"
      >
        <.input field={@form[:name]} label="Name" placeholder="Firewall · high confidence" required />
        <.input
          field={@form[:slug]}
          label="Address: /feeds/….txt"
          placeholder={if @live_action == :new, do: "Made from the name if you leave it empty"}
          class="font-mono"
        />
        <p class="mt-6 text-gray-600">
          Choose no type and no verdict for a list of only the values you add.
        </p>
        <div class="my-6 grid gap-6 sm:grid-cols-2">
          <.checkbox_group
            title="Types"
            name={@form[:types].name <> "[]"}
            options={for type <- Normalise.types(), do: {to_string(type), long_type_label(type), nil}}
            checked={strings(@form[:types].value)}
            errors={@form[:types].errors}
          />
          <.checkbox_group
            title="Verdicts"
            name={@form[:verdicts].name <> "[]"}
            options={
              for verdict <- [:malicious, :suspicious, :unknown],
                  do: {to_string(verdict), verdict_label(verdict), nil}
            }
            checked={strings(@form[:verdicts].value)}
            errors={@form[:verdicts].errors}
          />
        </div>
        <.input field={@form[:min_score]} type="number" min="0" max="100" label="Lowest score" />
        <.input
          name={@form[:labels].name}
          id={@form[:labels].id}
          value={Enum.join(@form[:labels].value, ", ")}
          label="Malware families or labels, separated by commas. Empty means any."
          placeholder="AsyncRAT, phishing"
        />
        <.input
          field={@form[:max_tlp]}
          type="select"
          label="Most restricted marking to publish"
          options={for tlp <- TLP.levels(), do: {tlp_label(tlp), tlp}}
        />
        <div class="mt-6 flex gap-3">
          <.button variant="primary" phx-disable-with="Saving…">Save</.button>
          <.button :if={@live_action == :new} navigate={~p"/blocklists"}>Cancel</.button>
          <.button :if={@live_action == :edit} patch={~p"/blocklists/#{@blocklist}"}>Cancel</.button>
        </div>
      </.form>
    </Layouts.app>
    """
  end

  defp breadcrumb(assigns) do
    ~H"""
    <nav class="mb-6">
      <.link navigate={~p"/blocklists"} class="text-blue-700 hover:underline">Blocklists</.link>
    </nav>
    """
  end

  @impl true
  def mount(_params, _session, socket), do: {:ok, assign(socket, token: nil)}

  # A search links here with the types and verdicts it shows.
  @impl true
  def handle_params(params, _uri, %{assigns: %{live_action: :new}} = socket) do
    filter = Map.take(params, ["types", "verdicts", "min_score"])
    changeset = Blocklists.change(%Blocklist{}, filter)

    {:noreply,
     assign(socket,
       page_title: "New blocklist",
       blocklist: %Blocklist{},
       form: to_form(changeset)
     )}
  end

  def handle_params(%{"id" => id}, _uri, socket), do: {:noreply, load(socket, id)}

  defp load(socket, id) do
    blocklist = Blocklists.get!(socket.assigns.current_scope, id)
    now = DateTime.utc_now()
    unserved = Blocklists.unserved(blocklist, now)
    entries = Enum.sort_by(blocklist.entries, &(not is_map_key(unserved, {&1.type, &1.value})))

    assign(socket,
      page_title: blocklist.name,
      blocklist: blocklist,
      count: Blocklists.count(blocklist, now),
      unserved: unserved,
      entries: Enum.take(entries, @max_entries),
      form: blocklist |> Blocklists.change() |> to_form(),
      entry_form: empty_form(%{"text" => "", "kind" => "exclude"}, "entry")
    )
  end

  @impl true
  def handle_event("validate", %{"blocklist" => params}, socket) do
    changeset = Blocklists.change(socket.assigns.blocklist, split_labels(params))
    {:noreply, assign(socket, form: to_form(changeset, action: :validate))}
  end

  def handle_event("save", %{"blocklist" => params}, socket) do
    save(socket, socket.assigns.live_action, split_labels(params))
  end

  def handle_event("rotate_token", _params, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns

    case Blocklists.rotate_token(scope, blocklist) do
      {:ok, _blocklist, token} -> {:noreply, assign(socket, token: token)}
      {:error, _changeset} -> {:noreply, gone(socket)}
    end
  end

  def handle_event("delete", _params, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns

    case Blocklists.delete(scope, blocklist) do
      {:ok, _blocklist} ->
        {:noreply,
         socket
         |> put_flash(:info, "Deleted #{blocklist.name}.")
         |> push_navigate(to: ~p"/blocklists")}

      {:error, _changeset} ->
        {:noreply, gone(socket)}
    end
  end

  def handle_event("add_entries", %{"entry" => %{"text" => text, "kind" => kind}}, socket)
      when kind in ["include", "exclude"] do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns

    with [_ | _] = values <- Extractor.extract(text),
         :ok <- Blocklists.put_entries(scope, blocklist, String.to_existing_atom(kind), values) do
      {:noreply, socket |> clear_flash() |> load(blocklist.id)}
    else
      [] ->
        {:noreply, put_flash(socket, :error, "No indicator found in this text.")}

      {:error, refusal} ->
        {:noreply, put_flash(socket, :error, refusal_text(refusal))}
    end
  end

  def handle_event("delete_entry", %{"id" => id}, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns
    :ok = Blocklists.delete_entry(scope, blocklist, id)
    {:noreply, load(socket, blocklist.id)}
  end

  defp save(socket, :new, params) do
    params = Map.update(params, "slug", "", &if(&1 == "", do: slug(params["name"]), else: &1))

    case Blocklists.create(socket.assigns.current_scope, params) do
      {:ok, blocklist, token} ->
        {:noreply, socket |> assign(token: token) |> push_patch(to: ~p"/blocklists/#{blocklist}")}

      {:error, changeset} ->
        {:noreply, assign(socket, form: to_form(changeset))}
    end
  end

  defp save(socket, :edit, params) do
    case Blocklists.update(socket.assigns.current_scope, socket.assigns.blocklist, params) do
      {:ok, blocklist} -> {:noreply, push_patch(socket, to: ~p"/blocklists/#{blocklist}")}
      {:error, changeset} -> {:noreply, assign(socket, form: to_form(changeset))}
    end
  end

  defp gone(socket) do
    socket
    |> put_flash(:error, "Somebody else has deleted this blocklist.")
    |> push_navigate(to: ~p"/blocklists")
  end

  defp slug(name) do
    name
    |> String.normalize(:nfd)
    |> String.downcase()
    |> String.replace(~r/[^a-z0-9\s-]/u, "")
    |> String.replace(~r/[\s-]+/, "-")
    |> String.trim("-")
    |> String.slice(0, 63)
  end

  defp split_labels(%{"labels" => labels} = params),
    do: %{params | "labels" => String.split(labels, ",", trim: true)}

  defp strings(values), do: Enum.map(values, &to_string/1)

  defp long_type_label(:ipv4_cidr), do: "IPv4 networks"
  defp long_type_label(:ipv6_cidr), do: "IPv6 networks"
  defp long_type_label(type), do: type_label(type)
end
