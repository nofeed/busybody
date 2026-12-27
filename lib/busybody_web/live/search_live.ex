defmodule BusybodyWeb.SearchLive do
  @moduledoc """
  Looks up pasted values.

  People paste alerts and emails, so the text stays in the memory of this process: it is not stored,
  not logged, and not in the address.
  """

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents, only: [new_token: 1, refusal_text: 1, rule: 1]
  import BusybodyWeb.IndicatorComponents
  import BusybodyWeb.SourceComponents, only: [excerpt: 1, status: 1]

  alias Busybody.Accounts.Scope
  alias Busybody.{Allowlist, Blocklists, Extractor, Intel, PrivateTask, Search, Sources}
  alias Busybody.Blocklists.Blocklist
  alias Busybody.Intel.Normalise

  @max_paste 1_000_000
  @read_timeout to_timeout(second: 5)
  @max_rows 1_000
  @newest 20
  @hashes [:md5, :sha1, :sha256, :sha512]

  @verdicts [:malicious, :suspicious, :unknown]

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        What do we know about this?
        <:subtitle>
          Paste an alert, an email or a list of IPs, domains, URLs, hashes or CIDRs.
          Defanged values such as 1.2.3[.]4 and hxxp:// work too.
        </:subtitle>
      </.header>

      <.form for={@form} id="search-form" phx-submit="search" class="flex flex-col gap-4 sm:flex-row">
        <div class="grow">
          <.input
            field={@form[:paste]}
            type="textarea"
            rows="4"
            aria-label="Values to look up"
            spellcheck="false"
            autocomplete="off"
            class="font-mono"
            phx-mounted={JS.focus()}
          />
        </div>
        <.button variant="primary" phx-disable-with="Looking up…" class="text-lg sm:w-44">
          Look up
        </.button>
      </.form>

      <p :if={@summary} id="search-summary" class="mt-2 text-gray-600">{@summary}</p>

      <div :if={!@summary} id="overview" class="mt-10 space-y-10">
        <section :if={@sources != []} id="feeds">
          <div class="mb-3 flex items-baseline justify-between">
            <h2 class="text-xl font-semibold">Feeds</h2>
            <.link navigate={~p"/sources"} class="text-blue-700 hover:underline">
              Turn on more, or add your own
            </.link>
          </div>
          <ul class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <li
              :for={row <- @sources}
              id={"feed-#{row.source.id}"}
              class="rounded-xl border border-gray-200 bg-white p-5"
            >
              <div class="flex items-start justify-between gap-3">
                <.link
                  navigate={~p"/sources/#{row.source}"}
                  class="font-semibold text-blue-700 hover:underline"
                >{row.source.name}</.link>
                <.status id={"status-#{row.source.id}"} status={row.status} />
              </div>
              <p class="mt-3">
                <span class="text-3xl font-semibold">{row.values}</span>
                {if row.values == 1, do: "value", else: "values"}
              </p>
              <p class="mt-1 text-sm text-gray-600">
                {row.new_today} new today (UTC)<span :if={row.last_run}>, last run
                <.local_time
                  id={"last-run-#{row.source.id}"}
                  at={row.last_run.started_at}
                  format="ago"
                /></span>
              </p>
            </li>
          </ul>
        </section>

        <section id="newest">
          <h2 class="text-xl font-semibold">Newest of {count(@live_count, "known value")}</h2>
          <p :if={@newest == []} id="no-values" class="mt-2 text-gray-600">
            Nothing yet. The first feeds are read a minute after busybody starts.
          </p>
          <div :if={@newest != []} class="mt-3">
            <.known_table id="newest-rows" rows={@newest} />
          </div>
        </section>
      </div>

      <div :if={@saved} id="saved" class="mt-8">
        <p class="mb-3">
          Saved as <.link
            navigate={~p"/blocklists/#{@saved.blocklist}"}
            class="text-blue-700 hover:underline"
          >{@saved.blocklist.name}</.link>.
        </p>
        <.new_token blocklist={@saved.blocklist} token={@saved.token} />
      </div>

      <section :if={@highlights.count > 0} id="pasted" class="mt-8">
        <.section_title count={@highlights.count}>In your text</.section_title>
        <pre class="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-gray-200 bg-white p-3 font-mono text-sm"><%= for {before, value} <- @highlights.places do %>{before}<mark class="rounded bg-amber-200">{value}</mark><% end %>{@highlights.rest}</pre>
      </section>

      <div
        :if={@type_options != [] or @internal_count > 0}
        class="mt-8 grid gap-8 lg:grid-cols-[14rem_1fr]"
      >
        <form id="search-filters" phx-change="filter" class="space-y-6">
          <.checkbox_group title="Type" name="types[]" options={@type_options} checked={@types} />
          <.checkbox_group
            title="Verdict"
            name="verdicts[]"
            options={@verdict_options}
            checked={@verdicts}
          />
          <.link
            :if={@blocklist_filter}
            id="save-as-blocklist"
            navigate={~p"/blocklists/new?#{@blocklist_filter}"}
            class="text-blue-700 hover:underline"
          >
            Save this filter as blocklist…
          </.link>
        </form>

        <div class="min-w-0 space-y-10">
          <section
            :if={@type_options != []}
            id="save-values"
            class="rounded-xl border border-gray-200 bg-white p-5"
          >
            <h2 class="text-lg font-semibold">Save as blocklist</h2>
            <p class="mt-1 text-gray-600">
              Makes a list of the ticked values and nothing else, also of those beyond the first rows shown.
            </p>
            <.form
              for={@save_form}
              id="save-form"
              phx-change="name_list"
              phx-submit="save_values"
              class="mt-3 flex flex-wrap items-start gap-3"
            >
              <div class="grow">
                <.input
                  field={@save_form[:name]}
                  aria-label="Name of the blocklist"
                  placeholder="Name"
                  autocomplete="off"
                  required
                />
                <.error :for={error <- translate_errors(@save_form.errors, :slug)}>
                  Address made from the name: {error}
                </.error>
              </div>
              <.button variant="primary" disabled={@saving? or @chosen == 0}>
                {if @saving?, do: "Saving…", else: "Save #{count(@chosen, "value")}"}
              </.button>
              <p :if={@hidden > 0} id="hidden-ticks" class="w-full text-amber-800">
                {count(@hidden, "ticked value")} {if @hidden == 1, do: "is", else: "are"} hidden by the filters and won’t be saved.
              </p>
            </.form>
            <div :if={@left_out.count > 0} id="left-out" class="mt-3">
              <h3 class="font-semibold">{count(@left_out.count, "value")} left out</h3>
              <.cut count={@left_out.count} />
              <ul class="mt-1 max-h-48 space-y-1 overflow-y-auto text-sm text-gray-700">
                <li :for={refusal <- @left_out.refusals}>{refusal_text(refusal)}</li>
              </ul>
            </div>
          </section>

          <section :if={@counts.known > 0} id="known">
            <.section_title count={@counts.known}>Known</.section_title>
            <.known_table id="known-rows" rows={@streams.known} target="_blank" />
          </section>

          <section :if={@counts.covered > 0} id="covered">
            <.section_title count={@counts.covered}>Inside a known network</.section_title>
            <p class="mb-3 text-gray-600">No source has reported these alone.</p>
            <.table id="covered-rows" rows={@streams.covered}>
              <:col :let={row}><.tick row={row} /></:col>
              <:col :let={row} label="Indicator">
                <.indicator_value of={row.match} />
                <.rules of={row} />
              </:col>
              <:col :let={row} label="Network">
                <.indicator_link of={row.network} target="_blank" />
              </:col>
              <:col :let={row} label="Verdict of the network">
                <.verdict_badge of={row.network} />
              </:col>
            </.table>
          </section>

          <section :if={@counts.missing > 0} id="missing">
            <.section_title count={@counts.missing}>Not in our data</.section_title>
            <p class="mb-3 text-gray-600">
              No source has reported these{if @missing_rules?,
                do: ", but your team has a rule for some of them"}.
            </p>
            <.missing_table id="missing-rows" rows={@streams.missing} />
          </section>

          <details
            :if={@counts.unsure > 0}
            id="unsure"
            open={@counts.unsure == @counts |> Map.values() |> Enum.sum() and @internal_count == 0}
            phx-mounted={JS.ignore_attributes("open")}
          >
            <summary class="cursor-pointer text-xl font-semibold">
              Maybe not indicators <span class="font-normal text-gray-500">{@counts.unsure}</span>
            </summary>
            <p class="my-3 text-gray-600">
              Names that may be files, and hashes that the text doesn’t call hashes. No source has
              reported these.
            </p>
            <.cut count={@counts.unsure} />
            <.missing_table id="unsure-rows" rows={@streams.unsure} />
          </details>

          <p
            :if={@counts |> Map.values() |> Enum.sum() == 0 and @type_options != []}
            id="all-hidden"
            class="text-gray-600"
          >
            The filters hide every result.
          </p>

          <section :if={@internal_count > 0} id="internal">
            <.section_title count={@internal_count}>Internal, not looked up</.section_title>
            <p class="mb-3 text-gray-600">
              Private, documentation and other addresses that are not on the public internet.
            </p>
            <.table id="internal-rows" rows={@streams.internal}>
              <:col :let={row} label="Indicator">
                <.indicator_value of={row.match} />
                <.rules of={row} />
              </:col>
              <:col :let={row} label="Type">{type_label(row.match.type)}</:col>
            </.table>
          </section>
        </div>
      </div>
    </Layouts.app>
    """
  end

  attr :id, :string, required: true
  attr :rows, :any, required: true
  attr :target, :string, default: nil

  defp known_table(assigns) do
    ~H"""
    <.table id={@id} rows={@rows}>
      <:col :let={row}><.tick row={row} /></:col>
      <:col :let={row} label="Indicator">
        <.indicator_link of={row.observable} target={@target} />
        <.copy_value of={row.observable} />
        <div class="text-sm text-gray-500">{note(row)}</div>
        <.rules of={row} />
      </:col>
      <:col :let={row} label="Verdict">
        <.verdict_badge of={row.observable} />
      </:col>
      <:col :let={row} label="Linked to">{linked_to(row.observable.source_reports)}</:col>
      <:col :let={row} label="Sources">{length(row.observable.source_reports)}</:col>
      <:col :let={row} label="Last seen">
        <.local_time
          id={"last-seen-#{row.observable.id}"}
          at={row.observable.last_seen}
          format="relative"
        />
      </:col>
      <:col :let={row} label="Expires">
        <.local_time
          id={"expires-#{row.observable.id}"}
          at={row.observable.expires_at}
          format="relative"
        />
      </:col>
    </.table>
    """
  end

  attr :of, :map, required: true
  attr :target, :string, default: nil

  # The text and the results live in this page, so leaving it loses them: a result opens in a new tab.
  defp indicator_link(assigns) do
    ~H"""
    <.link
      navigate={~p"/indicators/#{@of.id}"}
      target={@target}
      rel={@target && "noopener"}
      aria-label={@target && "#{display_value(@of)}, opens in a new tab"}
      class="inline-block min-w-48 break-all font-mono text-blue-700 hover:underline"
    >{display_value(@of)}<.icon
      :if={@target}
      name="hero-arrow-top-right-on-square"
      class="ml-1 size-4"
    /></.link>
    """
  end

  attr :id, :string, required: true
  attr :rows, :any, required: true

  defp missing_table(assigns) do
    ~H"""
    <.table id={@id} rows={@rows}>
      <:col :let={row}><.tick row={row} /></:col>
      <:col :let={row} label="Indicator">
        <.indicator_value of={row.match} />
        <.rules of={row} />
      </:col>
      <:col :let={row} label="Type">
        {type_label(row.match.type)}{known_ips(row.known_ips)}
      </:col>
    </.table>
    """
  end

  attr :of, :map, required: true

  defp rules(assigns) do
    ~H"""
    <div :for={rule <- @of.rules} class="text-sm font-semibold">
      <.rule of={rule} target="_blank" />
    </div>
    """
  end

  attr :row, :map, required: true

  defp tick(assigns) do
    ~H"""
    <input
      :if={@row.place}
      id={"tick-#{@row.place}"}
      type="checkbox"
      checked={@row.ticked}
      phx-click="tick"
      phx-value-place={@row.place}
      aria-label="Save this value"
      class="size-4 accent-blue-700"
    />
    """
  end

  attr :count, :integer, required: true
  slot :inner_block, required: true

  defp section_title(assigns) do
    ~H"""
    <h2 class="mb-3 text-xl font-semibold">
      {render_slot(@inner_block)} <span class="font-normal text-gray-500">{@count}</span>
    </h2>
    <.cut count={@count} />
    """
  end

  attr :count, :integer, required: true

  defp cut(assigns) do
    assigns = assign(assigns, max: @max_rows)

    ~H"""
    <p :if={@count > @max} class="mb-3 text-gray-600">Showing the first {@max} of {@count}.</p>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     socket
     |> stream_configure(:known, dom_id: &"known-#{&1.observable.id}")
     |> stream_configure(:missing, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")
     |> stream_configure(:unsure, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")
     |> stream_configure(:covered, dom_id: &"covered-#{&1.match.type}-#{&1.match.value}")
     |> stream_configure(:internal, dom_id: &"internal-#{&1.match.type}-#{&1.match.value}")
     |> assign(form: to_form(%{"paste" => ""}, as: "search"))
     |> assign(save_form: empty_form(%{"name" => ""}, "list"), saving?: false, saved: nil)
     |> overview()
     |> clear(nil)}
  end

  @impl true
  def handle_event("search", %{"search" => %{"paste" => text}}, socket) do
    if byte_size(text) > @max_paste do
      {:noreply, put_flash(socket, :error, "Too much text for one search. Paste fewer values.")}
    else
      {:noreply,
       socket
       |> clear_flash()
       |> assign(form: to_form(%{"paste" => text}, as: "search"))
       |> clear("Looking up…")
       |> cancel_async(:read)
       |> start_async(:read, fn -> read(text) end)}
    end
  end

  def handle_event("filter", params, socket) do
    checked = {Map.get(params, "types", []), Map.get(params, "verdicts", [])}
    {:noreply, load(socket, checked)}
  end

  # A browser sends the value of a checkbox only when it is ticked.
  def handle_event("tick", %{"place" => place} = params, socket) do
    change = if is_map_key(params, "value"), do: &MapSet.put/2, else: &MapSet.delete/2
    {:noreply, socket |> update(:ticked, &change.(&1, place)) |> count_chosen()}
  end

  def handle_event("name_list", %{"list" => params}, socket),
    do: {:noreply, assign(socket, save_form: to_form(params, as: "list"))}

  def handle_event("save_values", %{"list" => %{"name" => name} = params}, socket) do
    scope = socket.assigns.current_scope
    list = %{name: name, slug: Blocklist.slug(name), types: [], verdicts: []}

    case chosen(socket) do
      [] ->
        {:noreply, put_flash(socket, :error, "Tick at least one value.")}

      values ->
        {:noreply,
         socket
         |> clear_flash()
         |> assign(save_form: to_form(params, as: "list"), saving?: true)
         |> start_async(:save, fn ->
           PrivateTask.run("Saving a blocklist", fn ->
             Blocklists.create_with(scope, list, values)
           end)
         end)}
    end
  end

  @impl true
  def handle_async(:read, {:ok, {:ok, result}}, socket) do
    summary = summary(socket.assigns.form.params["paste"], result.matches)
    {:noreply, show(socket, summary, result)}
  end

  def handle_async(:read, {:ok, {:error, reason}}, socket), do: {:noreply, fail(socket, reason)}
  def handle_async(:read, {:exit, _reason}, socket), do: {:noreply, fail(socket, :crashed)}

  def handle_async(:save, {:ok, result}, socket),
    do: {:noreply, socket |> assign(saving?: false) |> saved(result)}

  def handle_async(:save, {:exit, _reason}, socket),
    do: handle_async(:save, {:ok, {:error, :crashed}}, socket)

  defp saved(socket, {:ok, {:ok, blocklist, token}}) do
    assign(socket,
      saved: %{blocklist: blocklist, token: token},
      save_form: empty_form(%{"name" => ""}, "list")
    )
  end

  defp saved(socket, {:ok, {:error, %Ecto.Changeset{errors: errors}}}) do
    params = socket.assigns.save_form.params
    assign(socket, save_form: to_form(params, as: "list", errors: errors, action: :insert))
  end

  defp saved(socket, {:ok, {:error, refusal}}),
    do: put_flash(socket, :error, refusal_text(refusal))

  defp saved(socket, {:error, :crashed}),
    do: put_flash(socket, :error, "Something went wrong, and the blocklist was not saved.")

  # Runs in a task. Were the page to crash on the lookup, its last message, and so the values
  # that the text holds, would be logged.
  defp read(text) do
    with {:ok, matches} <- Extractor.Defang.extract(text, @read_timeout),
         do: PrivateTask.run("Looking up a pasted text", fn -> result(text, matches) end)
  end

  defp result(text, found) do
    # The surest finding of a value counts.
    matches =
      found
      |> Enum.sort_by(&{unsure?(&1), :host_bits in &1.tags})
      |> Enum.uniq_by(&{&1.type, &1.value})

    public = Enum.reject(matches, &internal?/1)
    allowed = Map.new(Allowlist.covering(matches), fn {key, entry} -> {key, [entry]} end)

    %{
      highlights: highlight(text, found),
      matches: matches,
      found: lookup(public),
      refusals: Blocklists.refusals(public),
      rules: Map.merge(Blocklists.entries_for(matches), allowed, fn _key, a, b -> a ++ b end)
    }
  end

  # The text up to the last value shown, or all of it when every value is.
  defp highlight(text, matches) do
    # A network written as one of its hosts gives two matches in one place.
    places = Enum.uniq_by(matches, & &1.start)

    {shown, position} =
      places
      |> Enum.take(@max_rows)
      |> Enum.map_reduce(0, fn match, position ->
        before = binary_part(text, position, match.start - position)
        value = display_value(%{type: match.type, value: match.raw})
        {{before, value}, match.start + match.length}
      end)

    count = length(places)

    rest =
      if count > @max_rows, do: "…", else: binary_part(text, position, byte_size(text) - position)

    %{count: count, places: shown, rest: rest}
  end

  defp lookup(matches), do: Search.lookup(matches, DateTime.utc_now())

  defp fail(socket, reason),
    do: socket |> clear(nil) |> put_flash(:error, failure(reason))

  defp failure(:timeout), do: "This text took too long to read. Paste a smaller part."
  defp failure(:crashed), do: "Something went wrong, and this text could not be looked up."

  defp clear(socket, summary),
    do:
      show(socket, summary, %{
        highlights: highlight("", []),
        matches: [],
        found: lookup([]),
        refusals: %{},
        rules: %{}
      })

  defp overview(socket) do
    now = DateTime.utc_now()

    newest =
      for observable <- Intel.newest(now, @newest),
          do: %{
            observable: observable,
            relation: :exact,
            known_ips: 0,
            unsure?: false,
            rules: [],
            place: nil,
            ticked: false
          }

    assign(socket,
      sources: enabled_sources(socket.assigns.current_scope, now),
      live_count: Intel.count_live(now),
      newest: newest
    )
  end

  # Only admins see how the feeds are doing.
  defp enabled_sources(scope, now) do
    if Scope.admin?(scope),
      do: Enum.filter(Sources.overview(scope, now), & &1.source.enabled),
      else: []
  end

  defp show(socket, summary, result) do
    {internal, public} = Enum.split_with(result.matches, &internal?/1)

    # The page names a value by its place, so a value that it sends is never saved.
    places =
      for {match, place} <- Enum.with_index(public),
          not is_map_key(result.refusals, {match.type, match.value}),
          into: %{},
          do: {{match.type, match.value}, Integer.to_string(place)}

    ticked =
      for match <- public,
          not unsure?(match) and :host_bits not in match.tags,
          place = places[{match.type, match.value}],
          into: MapSet.new(),
          do: place

    socket
    |> assign(
      summary: summary,
      highlights: result.highlights,
      internal_count: length(internal),
      found: result.found,
      refusals: result.refusals,
      rules: result.rules,
      places: places,
      ticked: ticked
    )
    |> assign(unsure: for(m <- public, unsure?(m), into: MapSet.new(), do: {m.type, m.value}))
    |> stream(:internal, internal_rows(internal, result.rules), reset: true)
    |> load(:all)
  end

  defp internal_rows(matches, rules) do
    for match <- Enum.take(matches, @max_rows),
        do: %{match: match, rules: Map.get(rules, {match.type, match.value}, [])}
  end

  defp internal?(match), do: Normalise.internal?(match.tags)

  defp unsure?(match),
    do:
      :ambiguous in match.tags or (match.type in [:domain | @hashes] and match.confidence == :low)

  defp load(socket, checked) do
    %{known: known, covered: covered, missing: missing} = socket.assigns.found
    type_options = type_options(known, covered ++ missing)
    verdict_options = verdict_options(known, covered, missing)

    {types, verdicts} =
      case checked do
        :all -> {Enum.map(type_options, &elem(&1, 0)), Enum.map(verdict_options, &elem(&1, 0))}
        {types, verdicts} -> {types, verdicts}
      end

    known =
      Enum.filter(known, fn %{observable: observable} ->
        type_label(observable.type) in types and to_string(observable.verdict) in verdicts
      end)

    covered =
      Enum.filter(covered, fn %{match: match, network: network} ->
        type_label(match.type) in types and to_string(network.verdict) in verdicts
      end)

    missing =
      Enum.filter(missing, &(type_label(&1.match.type) in types and "missing" in verdicts))

    known =
      for row <- known, do: Map.put(row, :unsure?, pasted(row) in socket.assigns.unsure)

    {unsure, missing} = Enum.split_with(missing, &unsure?(&1.match))

    groups = %{
      known: known,
      covered: covered,
      missing: missing,
      unsure: unsure
    }

    pasted = for {_group, rows} <- groups, row <- rows, key = pasted(row), do: key
    refusals = for key <- pasted, refusal = socket.assigns.refusals[key], do: refusal

    socket
    |> assign(shown: pasted)
    |> assign(missing_rules?: Enum.any?(missing, &is_map_key(socket.assigns.rules, pasted(&1))))
    |> assign(left_out: %{count: length(refusals), refusals: Enum.take(refusals, @max_rows)})
    |> count_chosen()
    |> assign(type_options: type_options, verdict_options: verdict_options)
    |> assign(types: types, verdicts: verdicts)
    |> assign(blocklist_filter: blocklist_filter(types, verdicts))
    |> assign(counts: Map.new(groups, fn {group, rows} -> {group, length(rows)} end))
    |> then(
      &Enum.reduce(groups, &1, fn {group, rows}, socket ->
        stream(socket, group, rows |> Enum.take(@max_rows) |> decorate(socket), reset: true)
      end)
    )
  end

  # The value of a row, if it was pasted. The others are only related to one that was.
  defp pasted(%{match: match}), do: {match.type, match.value}

  defp pasted(%{observable: observable, relation: :exact}),
    do: {observable.type, observable.value}

  defp pasted(%{relation: _related}), do: nil

  defp decorate(rows, %{assigns: %{places: places, ticked: ticked, rules: rules}}) do
    for row <- rows do
      key = pasted(row)
      place = places[key]
      Map.merge(row, %{place: place, ticked: place in ticked, rules: Map.get(rules, key, [])})
    end
  end

  defp count_chosen(%{assigns: %{places: places, ticked: ticked}} = socket) do
    chosen = length(chosen(socket))
    all = Enum.count(places, fn {_value, place} -> place in ticked end)
    assign(socket, chosen: chosen, hidden: all - chosen)
  end

  defp chosen(%{assigns: %{shown: shown, places: places, ticked: ticked}}) do
    for {type, value} = key <- shown, places[key] in ticked, do: %{type: type, value: value}
  end

  # The verdicts decide, so the lowest score is 0. Values that are not in our data have no verdict.
  defp blocklist_filter(type_labels, verdicts) do
    types = for type <- Normalise.types(), type_label(type) in type_labels, do: type
    verdicts = for verdict <- @verdicts, to_string(verdict) in verdicts, do: verdict
    if types != [] and verdicts != [], do: %{types: types, verdicts: verdicts, min_score: 0}
  end

  defp type_options(known, others) do
    (Enum.map(known, & &1.observable.type) ++ Enum.map(others, & &1.match.type))
    |> count_types()
    |> Enum.map(fn {label, count} -> {label, label, count} end)
  end

  defp verdict_options(known, covered, missing) do
    counts =
      (Enum.map(known, & &1.observable) ++ Enum.map(covered, & &1.network))
      |> Enum.frequencies_by(& &1.verdict)

    known =
      for verdict <- @verdicts,
          count = counts[verdict],
          do: {to_string(verdict), verdict_label(verdict), count}

    case length(missing) do
      0 -> known
      count -> known ++ [{"missing", "Not in our data", count}]
    end
  end

  defp count_types(types), do: types |> Enum.frequencies_by(&type_label/1) |> Enum.sort()

  defp summary("", _matches), do: nil

  defp summary(_text, []),
    do: "No indicator found in this text."

  defp summary(_text, matches) do
    types =
      matches
      |> Enum.map(& &1.type)
      |> count_types()
      |> Enum.map_join(", ", fn {label, count} -> "#{count} #{label}" end)

    "Found #{count(length(matches), "indicator")}: #{types}."
  end

  defp note(%{observable: observable, relation: relation, known_ips: known_ips} = row) do
    type_label(observable.type) <>
      unsure(row) <>
      relation(relation) <>
      known_ips(known_ips) <>
      partial(observable.source_reports)
  end

  defp unsure(%{unsure?: false}), do: ""

  defp unsure(%{observable: %{type: type}}) when type in @hashes,
    do: " · the text doesn’t call it a hash"

  defp unsure(_row), do: " · the text may mean a file or a longer name"

  # Blocklists never serve a value on partial reports alone.
  defp partial([_ | _] = reports) do
    if Enum.all?(reports, & &1.partial),
      do: " · only with another condition, so not blocked",
      else: ""
  end

  defp partial([]), do: ""

  defp relation(:exact), do: ""
  defp relation({:contains, value}), do: " · contains #{display_value(value)}"
  defp relation({:inside, value}), do: " · inside #{display_value(value)}"

  defp known_ips(0), do: ""
  defp known_ips(count), do: " · #{count(count, "known IP")} inside"

  defp linked_to(reports) do
    case reports |> Enum.flat_map(&Enum.take(&1.labels, 2)) |> Enum.uniq() |> Enum.take(3) do
      [] -> "—"
      labels -> labels |> Enum.join(", ") |> excerpt()
    end
  end
end
