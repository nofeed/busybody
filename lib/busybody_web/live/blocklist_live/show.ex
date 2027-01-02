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
  @refresh_after :timer.seconds(2)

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

      <.new_token :if={@token} blocklist={@blocklist} token={@token} />

      <.held
        :if={@blocklist.held}
        held={@blocklist.held}
        size={@count}
        preview={@preview}
        form={Scope.admin?(@current_scope) && @accept_form}
      />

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
          <p :if={@blocklist.waiting != []} id="calculating" class="text-sm text-gray-600">
            Calculating what is on the list…
          </p>
          <p :if={@kept_off} id="kept-off" class="text-sm text-gray-600">
            {count(@kept_off, "value")} kept off: fewer than {@blocklist.min_providers} providers report {if @kept_off ==
                                                                                                               1,
                                                                                                             do:
                                                                                                               "it",
                                                                                                             else:
                                                                                                               "them"}.
          </p>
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

      <section :if={@changes != []} class="mt-10">
        <h2 class="text-xl font-semibold">Changes</h2>
        <p class="mt-1 mb-4 text-gray-600">The last 20, of at most 90 days.</p>
        <ul id="changes" class="divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white">
          <li :for={change <- @changes} id={"change-#{change.number}"} class="px-6 py-3">
            <div class="flex flex-wrap items-baseline justify-between gap-x-6">
              <p>
                <.local_time id={"changed-#{change.number}"} at={change.inserted_at} format="ago" />: {change.added} added, {change.removed} removed, {count(
                  change.size,
                  "value"
                )} after it
              </p>
              <button
                type="button"
                phx-click="open_change"
                phx-value-number={change.number}
                aria-expanded={to_string(@opened[:number] == change.number)}
                class="cursor-pointer text-blue-700 hover:underline"
              >
                {if @opened[:number] == change.number, do: "Hide values", else: "Show values"}
              </button>
            </div>
            <p class="text-sm text-gray-600">{Enum.map_join(change.causes, " · ", &cause_text/1)}</p>
            <div :if={@opened[:number] == change.number} class="grid gap-x-6 sm:grid-cols-2">
              <.some_values
                id="change-added"
                title="Added"
                values={@opened.added}
                all={change.added}
                open
              />
              <.some_values
                id="change-removed"
                title="Removed"
                values={@opened.removed}
                all={change.removed}
                open
              />
            </div>
          </li>
        </ul>
      </section>
    </Layouts.app>
    """
  end

  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.breadcrumb />
      <.header>{@page_title}</.header>
      <p
        :if={@blocklist.held}
        id="form-held"
        class="mb-6 max-w-2xl rounded-xl border border-red-200 bg-red-50 p-4"
      >
        A sudden change of this list is held. Saving this form doesn't apply it: an admin has to accept
        it on the list's page.
      </p>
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
          field={@form[:min_providers]}
          type="number"
          min="1"
          max="10"
          label="Providers that must report a value"
        />
        <p id="by-providers" class="-mt-2 mb-3 text-sm text-gray-600">
          Sources of one provider count once.
          <span :if={@by_providers}>
            The list would have {count(elem(@by_providers, 0), "value")} with 1 provider, and {elem(
              @by_providers,
              1
            )} with 2.
          </span>
        </p>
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
        <h2 class="mt-8 text-lg font-semibold">Sudden changes</h2>
        <p class="mt-1 mb-4 text-gray-600">
          When the sources change the list by more than this, firewalls keep getting the list as it
          was, until an admin accepts the change. Only an admin can set these limits.
        </p>
        <fieldset disabled={!Scope.admin?(@current_scope)} class="grid gap-x-6 sm:grid-cols-3">
          <legend class="mb-2 text-sm font-semibold text-gray-600">In an hour</legend>
          <.input field={@form[:max_growth]} type="number" min="1" max="1000" label="Growth, in %" />
          <.input field={@form[:max_shrinking]} type="number" min="1" max="100" label="Loss, in %" />
          <.input field={@form[:max_added]} type="number" min="1" label="New values" />
        </fieldset>
        <fieldset disabled={!Scope.admin?(@current_scope)} class="mt-3 grid gap-x-6 sm:grid-cols-3">
          <legend class="mb-2 text-sm font-semibold text-gray-600">In 24 hours</legend>
          <.input field={@form[:day_growth]} type="number" min="1" max="2000" label="Growth, in %" />
          <.input field={@form[:day_shrinking]} type="number" min="1" max="100" label="Loss, in %" />
          <.input field={@form[:day_added]} type="number" min="1" label="New values" />
        </fieldset>
        <p class="text-gray-600">
          Empty means twice the growth and new values of an hour, and the same loss.
        </p>
        <p id="selected" class="mt-6">
          <span :if={@selected == nil}>Counting what this filter selects…</span>
          <span :if={@selected}>
            This filter selects <span class="font-semibold">{count(@selected, "value")}</span> now.
          </span>
        </p>
        <p :if={@waiting} id="waiting" class="mt-1">
          Waiting from before your edit: {count(@waiting.values, "value")}{if @waiting.held?,
            do: ", which would be held"}.
        </p>
        <div class="mt-3 flex gap-3">
          <.button variant="primary" phx-disable-with="Saving…" disabled={@selected == nil}>Save</.button>
          <.button :if={@live_action == :new} navigate={~p"/blocklists"}>Cancel</.button>
          <.button :if={@live_action == :edit} patch={~p"/blocklists/#{@blocklist}"}>Cancel</.button>
        </div>
      </.form>
    </Layouts.app>
    """
  end

  attr :held, Blocklists.Held, required: true
  attr :size, :integer, required: true
  attr :preview, :any, required: true, doc: "nil until it is computed"
  attr :form, :any, required: true, doc: "nothing for a person who may not accept"

  defp held(assigns) do
    ~H"""
    <section id="held" class="mb-8 rounded-xl border border-red-200 bg-red-50 p-6">
      <h2 class="text-lg font-semibold">A sudden change is held</h2>
      <p class="mt-1 text-gray-700">
        Firewalls keep getting the {count(@size, "value")} from before. The change was held
        <.local_time
          id="held-since"
          at={@held.since}
          format="ago"
        />, and values that have expired since then stay on the list too.
      </p>
      <p :if={@held.expected} id="held-expected" class="mt-3 text-gray-700">
        The filter was saved for {count(@held.expected, "value")}, and the list would now have {@held.size}.
      </p>
      <p :if={@held.void} id="held-void" class="mt-3 font-semibold">
        The last acceptance was not applied, because {void_text(@held.void)}. Check the numbers and
        accept again.
      </p>
      <p :if={!@preview} class="mt-4 text-gray-600">Calculating what would change…</p>
      <div :if={@preview} id="held-preview" class="mt-4">
        <p>
          If you accept: {count(@preview.seen.added, "value")} added, {@preview.seen.removed} removed, and {count(
            @preview.seen.size,
            "value"
          )} on the list.
          <span :if={@preview.seen.size == 0} class="font-semibold">The list will be empty.</span>
        </p>
        <ul :if={@preview.sources != []} id="held-sources" class="mt-3">
          <li :for={{name, count} <- @preview.sources}>{name}: {count} of the added values</li>
        </ul>
        <.some_values id="held-added" title="Added" values={@preview.added} all={@preview.seen.added} />
        <.some_values
          id="held-removed"
          title="Removed"
          values={@preview.removed}
          all={@preview.seen.removed}
        />
        <.form :if={@form} for={@form} id="accept-form" phx-submit="accept" class="mt-6">
          <.input
            field={@form[:reason]}
            label="Why is this change right? This goes in the audit log."
            maxlength="500"
            required
          />
          <.button variant="primary" phx-disable-with="Accepting…" class="mt-3">
            Accept the change
          </.button>
        </.form>
        <p :if={!@form} class="mt-4 text-gray-600">An admin can accept it.</p>
      </div>
    </section>
    """
  end

  defp void_text(:late), do: "it was more than 10 minutes after the numbers were calculated"
  defp void_text(:added), do: "other values would have been added"
  defp void_text(:removed), do: "more values would have been removed"

  defp cause_text(:fetch), do: "A source was read"
  defp cause_text(:rescoring), do: "Scores were calculated again"
  defp cause_text(:withdrawal), do: "A source was withdrawn"
  defp cause_text(:restoring), do: "A source was restored"
  defp cause_text(:edit), do: "Somebody edited the list"
  defp cause_text(:never_block), do: "“Never block” was changed"
  defp cause_text(:false_positive), do: "A false positive was marked or taken back"
  defp cause_text(:expiry), do: "Values expired"
  defp cause_text(:acceptance), do: "An admin accepted a held change"

  attr :id, :string, required: true
  attr :title, :string, required: true
  attr :values, :list, required: true
  attr :all, :integer, required: true
  attr :open, :boolean, default: false

  defp some_values(assigns) do
    ~H"""
    <details :if={@values != []} id={@id} open={@open} class="mt-3">
      <summary class="cursor-pointer">
        {@title}: {if @all > length(@values),
          do: "the first #{length(@values)} of #{@all}",
          else: @all}
      </summary>
      <ul class="mt-2 max-h-64 overflow-y-auto">
        <li :for={value <- @values}><.indicator_value of={value} id_prefix={@id} /></li>
      </ul>
    </details>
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
  def mount(_params, _session, socket),
    do:
      {:ok,
       assign(socket,
         token: nil,
         filter: nil,
         selected: 0,
         by_providers: nil,
         kept_off: nil,
         preview: nil,
         waiting: nil,
         opened: nil
       )}

  # A search links here with the types and verdicts it shows.
  @impl true
  def handle_params(params, _uri, %{assigns: %{live_action: :new}} = socket) do
    filter = Map.take(params, ["types", "verdicts", "min_score"])
    changeset = Blocklists.change(socket.assigns.current_scope, %Blocklist{}, filter)

    {:noreply,
     socket
     |> assign(page_title: "New blocklist", blocklist: %Blocklist{}, form: to_form(changeset))
     |> count_selected(changeset)}
  end

  def handle_params(%{"id" => id}, _uri, %{assigns: %{live_action: :edit}} = socket) do
    socket = load(socket, id)
    %{blocklist: blocklist, form: form} = socket.assigns

    {:noreply,
     socket
     |> count_selected(form.source)
     |> assign(waiting: nil)
     |> start_async(:waiting, fn -> Blocklists.waiting(blocklist, DateTime.utc_now()) end)}
  end

  def handle_params(%{"id" => id}, _uri, socket), do: {:noreply, load(socket, id)}

  # A new name does not change what the filter selects.
  defp count_selected(socket, changeset) do
    blocklist = Ecto.Changeset.apply_changes(changeset)

    filter =
      Map.take(blocklist, [:types, :verdicts, :min_score, :min_providers, :labels, :max_tlp])

    if filter == socket.assigns.filter or Enum.any?(Map.keys(filter), &changeset.errors[&1]) do
      socket
    else
      socket
      |> assign(filter: filter, selected: nil, by_providers: nil)
      |> start_async(:selected, fn -> Blocklists.count(blocklist, DateTime.utc_now()) end)
      |> start_async(:by_providers, fn ->
        Blocklists.count_by_providers(blocklist, DateTime.utc_now())
      end)
    end
  end

  defp load(socket, id) do
    blocklist = Blocklists.get!(socket.assigns.current_scope, id)
    now = DateTime.utc_now()
    unserved = Blocklists.unserved(blocklist, now)
    entries = Enum.sort_by(blocklist.entries, &(not is_map_key(unserved, {&1.type, &1.value})))

    assign(socket,
      page_title: blocklist.name,
      blocklist: blocklist,
      unserved: unserved,
      entries: Enum.take(entries, @max_entries),
      form: socket.assigns.current_scope |> Blocklists.change(blocklist) |> to_form(),
      accept_form: to_form(%{"reason" => ""}, as: :accept),
      entry_form: empty_form(%{"text" => "", "kind" => "exclude"}, "entry")
    )
    |> show_size()
  end

  defp show_size(%{assigns: %{blocklist: blocklist}} = socket) do
    if connected?(socket) and blocklist.waiting != [],
      do: Process.send_after(self(), :refresh, @refresh_after)

    socket
    |> assign(count: Blocklists.size(blocklist), changes: Blocklists.recent_changes(blocklist))
    |> preview()
    |> kept_off()
  end

  defp kept_off(%{assigns: %{live_action: :show, blocklist: %{waiting: []} = blocklist}} = socket)
       when blocklist.min_providers > 1 do
    start_async(socket, :kept_off, fn ->
      Blocklists.count_kept_off(blocklist, DateTime.utc_now())
    end)
  end

  defp kept_off(socket), do: assign(socket, kept_off: nil)

  defp preview(%{assigns: %{blocklist: %{held: nil}}} = socket), do: assign(socket, preview: nil)

  defp preview(%{assigns: %{live_action: :show, blocklist: %{waiting: []} = blocklist}} = socket) do
    socket
    |> assign(preview: nil)
    |> start_async(:preview, fn -> Blocklists.preview(blocklist, DateTime.utc_now()) end)
  end

  defp preview(socket), do: assign(socket, preview: nil)

  @impl true
  def handle_async(:preview, {:ok, preview}, socket),
    do: {:noreply, assign(socket, preview: preview)}

  def handle_async(:selected, {:ok, selected}, socket),
    do: {:noreply, assign(socket, selected: selected)}

  def handle_async(:by_providers, {:ok, counts}, socket),
    do: {:noreply, assign(socket, by_providers: counts)}

  def handle_async(:kept_off, {:ok, kept_off}, socket),
    do: {:noreply, assign(socket, kept_off: kept_off)}

  # These only inform, and can take too long on a very large list.
  def handle_async(name, {:exit, _reason}, socket) when name in [:by_providers, :kept_off],
    do: {:noreply, socket}

  def handle_async(:waiting, {:ok, waiting}, socket),
    do: {:noreply, assign(socket, waiting: waiting)}

  # Not the forms: a person may be typing.
  @impl true
  def handle_info(:refresh, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns
    {:noreply, socket |> assign(blocklist: Blocklists.get!(scope, blocklist.id)) |> show_size()}
  end

  @impl true
  def handle_event("validate", %{"blocklist" => params}, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns
    changeset = Blocklists.change(scope, blocklist, split_labels(params))
    socket = assign(socket, form: to_form(changeset, action: :validate))
    {:noreply, count_selected(socket, changeset)}
  end

  def handle_event("save", %{"blocklist" => params}, socket) do
    {:noreply, socket} = handle_event("validate", %{"blocklist" => params}, socket)

    # The button waits for the count, so only a message that no page sends comes before it.
    if socket.assigns.selected,
      do: save(socket, socket.assigns.live_action, split_labels(params)),
      else: {:noreply, socket}
  end

  def handle_event("rotate_token", _params, socket) do
    %{current_scope: scope, blocklist: blocklist} = socket.assigns

    case Blocklists.rotate_token(scope, blocklist) do
      {:ok, _blocklist, token} -> {:noreply, assign(socket, token: token)}
      {:error, _changeset} -> {:noreply, gone(socket)}
    end
  end

  def handle_event("accept", %{"accept" => %{"reason" => reason}}, socket)
      when socket.assigns.preview != nil do
    %{current_scope: scope, blocklist: blocklist, preview: preview} = socket.assigns

    message =
      case Blocklists.accept(scope, blocklist, preview.seen, reason) do
        :ok ->
          {:info, "Accepted. In a moment the change is applied, if it is still the one you saw."}

        {:error, :no_reason} ->
          {:error, "Not accepted: write a reason of at most 500 characters."}

        {:error, :changed} ->
          {:error, "This change is not held any more."}
      end

    {kind, text} = message
    {:noreply, socket |> put_flash(kind, text) |> load(blocklist.id)}
  end

  def handle_event("open_change", %{"number" => number}, socket) do
    %{changes: changes, opened: opened} = socket.assigns
    change = Enum.find(changes, &(to_string(&1.number) == number))

    opened =
      if change != nil and opened[:number] != change.number,
        do: change |> Blocklists.changed_values() |> Map.put(:number, change.number)

    {:noreply, assign(socket, opened: opened)}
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

    with {:ok, [_ | _] = values} <- Extractor.extract(text, Extractor.timeout()),
         :ok <- Blocklists.put_entries(scope, blocklist, String.to_existing_atom(kind), values) do
      {:noreply, socket |> clear_flash() |> load(blocklist.id)}
    else
      {:ok, []} ->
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
    params =
      Map.update(params, "slug", "", &if(&1 == "", do: Blocklist.slug(params["name"]), else: &1))

    case Blocklists.create(socket.assigns.current_scope, params, socket.assigns.selected) do
      {:ok, blocklist, token} ->
        {:noreply, socket |> assign(token: token) |> push_patch(to: ~p"/blocklists/#{blocklist}")}

      {:error, changeset} ->
        {:noreply, assign(socket, form: to_form(changeset))}
    end
  end

  defp save(socket, :edit, params) do
    %{current_scope: scope, blocklist: blocklist, selected: selected} = socket.assigns

    case Blocklists.update(scope, blocklist, params, selected) do
      {:ok, blocklist} ->
        {:noreply,
         socket
         |> say_held(Blocklists.get!(scope, blocklist.id).held)
         |> push_patch(to: ~p"/blocklists/#{blocklist}")}

      {:error, changeset} ->
        {:noreply, assign(socket, form: to_form(changeset))}
    end
  end

  defp say_held(socket, nil), do: socket

  defp say_held(socket, held) do
    message =
      "A change of #{count(held.added + held.removed, "value")} was waiting on this list from " <>
        "before your edit. It is held. Your filter is saved."

    put_flash(socket, :info, message)
  end

  defp gone(socket) do
    socket
    |> put_flash(:error, "Somebody else has deleted this blocklist.")
    |> push_navigate(to: ~p"/blocklists")
  end

  defp split_labels(%{"labels" => labels} = params),
    do: %{params | "labels" => String.split(labels, ",", trim: true)}

  defp strings(values), do: Enum.map(values, &to_string/1)

  defp long_type_label(:ipv4_cidr), do: "IPv4 networks"
  defp long_type_label(:ipv6_cidr), do: "IPv6 networks"
  defp long_type_label(type), do: type_label(type)
end
