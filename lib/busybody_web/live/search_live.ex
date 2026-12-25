defmodule BusybodyWeb.SearchLive do
  @moduledoc """
  Looks up pasted values.

  People paste alerts and emails, so the text stays in the memory of this process: it is not stored,
  not logged, and not in the address.
  """

  use BusybodyWeb, :live_view

  import BusybodyWeb.IndicatorComponents
  import BusybodyWeb.SourceComponents, only: [excerpt: 1]

  alias Busybody.{Extractor, Search}
  alias Busybody.Intel.Normalise

  @max_paste 1_000_000
  @read_timeout to_timeout(second: 5)
  @max_rows 1_000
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
            Save as blocklist…
          </.link>
        </form>

        <div class="min-w-0 space-y-10">
          <section :if={@counts.known > 0} id="known">
            <.section_title count={@counts.known}>Known</.section_title>
            <.known_table id="known-rows" rows={@streams.known} />
          </section>

          <section :if={@counts.missing > 0} id="missing">
            <.section_title count={@counts.missing}>Not in our data</.section_title>
            <p class="mb-3 text-gray-600">No source has reported these.</p>
            <.missing_table id="missing-rows" rows={@streams.missing} />
          </section>

          <details :if={@counts.unsure_known + @counts.unsure_missing > 0} id="unsure">
            <summary class="cursor-pointer text-xl font-semibold">
              Maybe not indicators
              <span class="font-normal text-gray-500">
                {@counts.unsure_known + @counts.unsure_missing}, {@counts.unsure_known} known
              </span>
            </summary>
            <p class="my-3 text-gray-600">
              Names that may be files, and hashes that the text doesn’t call hashes.
            </p>
            <div class="space-y-6">
              <div :if={@counts.unsure_known > 0}>
                <.cut count={@counts.unsure_known} />
                <.known_table id="unsure-known-rows" rows={@streams.unsure_known} />
              </div>
              <div :if={@counts.unsure_missing > 0}>
                <.cut count={@counts.unsure_missing} />
                <.missing_table id="unsure-missing-rows" rows={@streams.unsure_missing} />
              </div>
            </div>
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
              <:col :let={match} label="Indicator">
                <.indicator_value of={match} />
              </:col>
              <:col :let={match} label="Type">{type_label(match.type)}</:col>
            </.table>
          </section>
        </div>
      </div>
    </Layouts.app>
    """
  end

  attr :id, :string, required: true
  attr :rows, :any, required: true

  defp known_table(assigns) do
    ~H"""
    <.table id={@id} rows={@rows}>
      <:col :let={row} label="Indicator">
        <.link
          navigate={~p"/indicators/#{row.observable.id}"}
          class="inline-block min-w-48 break-all font-mono text-blue-700 hover:underline"
        >{display_value(row.observable)}</.link>
        <.copy_value of={row.observable} />
        <div class="text-sm text-gray-500">{note(row)}</div>
      </:col>
      <:col :let={row} label="Verdict">
        <.verdict_badge verdict={row.observable.verdict} score={row.observable.score} />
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

  attr :id, :string, required: true
  attr :rows, :any, required: true

  defp missing_table(assigns) do
    ~H"""
    <.table id={@id} rows={@rows}>
      <:col :let={row} label="Indicator">
        <.indicator_value of={row.match} />
      </:col>
      <:col :let={row} label="Type">
        {type_label(row.match.type)}{known_ips(row.known_ips)}
      </:col>
    </.table>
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
     |> stream_configure(:unsure_known, dom_id: &"known-#{&1.observable.id}")
     |> stream_configure(:missing, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")
     |> stream_configure(:unsure_missing, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")
     |> stream_configure(:internal, dom_id: &"internal-#{&1.type}-#{&1.value}")
     |> assign(form: to_form(%{"paste" => ""}, as: "search"))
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

  @impl true
  def handle_async(:read, {:ok, {:ok, highlights, matches, found}}, socket) do
    summary = summary(socket.assigns.form.params["paste"], matches)
    {:noreply, show(socket, summary, highlights, matches, found)}
  end

  def handle_async(:read, {:ok, {:error, reason}}, socket), do: {:noreply, fail(socket, reason)}
  def handle_async(:read, {:exit, _reason}, socket), do: {:noreply, fail(socket, :crashed)}

  # Runs in a task. Were the page to crash on the lookup, its last message, and so the values
  # that the text holds, would be logged.
  defp read(text) do
    with {:ok, matches} <- Extractor.Defang.extract(text, @read_timeout) do
      highlights = highlight(text, matches)
      # The surest finding of a value counts.
      matches = matches |> Enum.sort_by(&unsure?/1) |> Enum.uniq_by(&{&1.type, &1.value})
      {:ok, highlights, matches, matches |> Enum.reject(&internal?/1) |> lookup()}
    end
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
    do: show(socket, summary, highlight("", []), [], lookup([]))

  defp show(socket, summary, highlights, matches, found) do
    {internal, public} = Enum.split_with(matches, &internal?/1)

    socket
    |> assign(
      summary: summary,
      highlights: highlights,
      internal_count: length(internal),
      found: found
    )
    |> assign(unsure: for(m <- public, unsure?(m), into: MapSet.new(), do: {m.type, m.value}))
    |> stream(:internal, Enum.take(internal, @max_rows), reset: true)
    |> load(:all)
  end

  defp internal?(match), do: Normalise.internal?(match.tags)

  defp unsure?(match),
    do:
      :ambiguous in match.tags or (match.type in [:domain | @hashes] and match.confidence == :low)

  defp load(socket, checked) do
    %{known: known, missing: missing} = socket.assigns.found
    type_options = type_options(known, missing)
    verdict_options = verdict_options(known, missing)

    {types, verdicts} =
      case checked do
        :all -> {Enum.map(type_options, &elem(&1, 0)), Enum.map(verdict_options, &elem(&1, 0))}
        {types, verdicts} -> {types, verdicts}
      end

    known =
      Enum.filter(known, fn %{observable: observable} ->
        type_label(observable.type) in types and to_string(observable.verdict) in verdicts
      end)

    missing =
      Enum.filter(missing, &(type_label(&1.match.type) in types and "missing" in verdicts))

    {unsure_known, known} =
      Enum.split_with(
        known,
        &({&1.observable.type, &1.observable.value} in socket.assigns.unsure)
      )

    {unsure_missing, missing} = Enum.split_with(missing, &unsure?(&1.match))

    groups = %{
      known: known,
      missing: missing,
      unsure_known: unsure_known,
      unsure_missing: unsure_missing
    }

    socket
    |> assign(type_options: type_options, verdict_options: verdict_options)
    |> assign(types: types, verdicts: verdicts)
    |> assign(blocklist_filter: blocklist_filter(types, verdicts))
    |> assign(counts: Map.new(groups, fn {group, rows} -> {group, length(rows)} end))
    |> then(
      &Enum.reduce(groups, &1, fn {group, rows}, socket ->
        stream(socket, group, Enum.take(rows, @max_rows), reset: true)
      end)
    )
  end

  # The verdicts decide, so the lowest score is 0. Values that are not in our data have no verdict.
  defp blocklist_filter(type_labels, verdicts) do
    types = for type <- Normalise.types(), type_label(type) in type_labels, do: type
    verdicts = for verdict <- @verdicts, to_string(verdict) in verdicts, do: verdict
    if types != [] and verdicts != [], do: %{types: types, verdicts: verdicts, min_score: 0}
  end

  defp type_options(known, missing) do
    (Enum.map(known, & &1.observable.type) ++ Enum.map(missing, & &1.match.type))
    |> count_types()
    |> Enum.map(fn {label, count} -> {label, label, count} end)
  end

  defp verdict_options(known, missing) do
    counts = Enum.frequencies_by(known, & &1.observable.verdict)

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

  defp note(%{observable: observable, relation: relation, known_ips: known_ips}) do
    type_label(observable.type) <>
      relation(relation) <>
      known_ips(known_ips) <>
      partial(observable.source_reports)
  end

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
