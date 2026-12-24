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

  @max_paste 100_000

  @verdicts [:malicious, :suspicious, :unknown]

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        What do we know about this?
        <:subtitle>
          Paste IPs, domains, URLs, hashes or CIDRs, separated by spaces, commas or new lines.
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

      <div :if={@matches != []} class="mt-8 grid gap-8 lg:grid-cols-[14rem_1fr]">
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
          <section :if={@known_count > 0} id="known">
            <.section_title count={@known_count}>Known</.section_title>
            <.table id="known-rows" rows={@streams.known}>
              <:col :let={row} label="Indicator">
                <.link
                  navigate={~p"/indicators/#{row.observable.id}"}
                  class="inline-block min-w-48 break-all font-mono text-blue-700 hover:underline"
                >{display_value(row.observable)}</.link>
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
          </section>

          <section :if={@missing_count > 0} id="missing">
            <.section_title count={@missing_count}>Not in our data</.section_title>
            <p class="mb-3 text-gray-600">No source has reported these.</p>
            <.table id="missing-rows" rows={@streams.missing}>
              <:col :let={row} label="Indicator">
                <span class="inline-block min-w-48 break-all font-mono">{row.match.raw}</span>
              </:col>
              <:col :let={row} label="Type">
                {type_label(row.match.type)}{known_ips(row.known_ips)}
              </:col>
            </.table>
          </section>

          <p :if={@known_count + @missing_count == 0} id="all-hidden" class="text-gray-600">
            The filters hide every result.
          </p>
        </div>
      </div>
    </Layouts.app>
    """
  end

  attr :count, :integer, required: true
  slot :inner_block, required: true

  defp section_title(assigns) do
    ~H"""
    <h2 class="mb-3 text-xl font-semibold">
      {render_slot(@inner_block)} <span class="font-normal text-gray-500">{@count}</span>
    </h2>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     socket
     |> stream_configure(:known, dom_id: &"known-#{&1.observable.id}")
     |> stream_configure(:missing, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")
     |> search("")}
  end

  @impl true
  def handle_event("search", %{"search" => %{"paste" => text}}, socket) do
    if byte_size(text) > @max_paste do
      {:noreply, put_flash(socket, :error, "Too much text for one search. Paste fewer values.")}
    else
      {:noreply, socket |> clear_flash() |> search(text)}
    end
  end

  def handle_event("filter", params, socket) do
    {:noreply, load(socket, {Map.get(params, "types", []), Map.get(params, "verdicts", [])})}
  end

  defp search(socket, text) do
    matches = Extractor.extract(text)

    socket
    |> assign(form: to_form(%{"paste" => text}, as: "search"), matches: matches)
    |> assign(summary: summary(text, matches))
    |> load(:all)
  end

  defp load(socket, checked) do
    %{known: known, missing: missing} = Search.lookup(socket.assigns.matches, DateTime.utc_now())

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

    socket
    |> assign(type_options: type_options, verdict_options: verdict_options)
    |> assign(types: types, verdicts: verdicts)
    |> assign(blocklist_filter: blocklist_filter(types, verdicts))
    |> assign(known_count: length(known), missing_count: length(missing))
    |> stream(:known, known, reset: true)
    |> stream(:missing, missing, reset: true)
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
    do: "No indicator found in this text. Separate the values with spaces, commas or new lines."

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
  defp relation({:contains, value}), do: " · contains #{value}"
  defp relation({:inside, value}), do: " · inside #{value}"

  defp known_ips(0), do: ""
  defp known_ips(count), do: " · #{count(count, "known IP")} inside"

  defp linked_to(reports) do
    case reports |> Enum.flat_map(&Enum.take(&1.labels, 2)) |> Enum.uniq() |> Enum.take(3) do
      [] -> "—"
      labels -> labels |> Enum.join(", ") |> excerpt()
    end
  end
end
