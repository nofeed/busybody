defmodule BusybodyWeb.SearchLive do
  @moduledoc "Looks up pasted values. The search is in the address, so it survives \"back\" and reload."

  use BusybodyWeb, :live_view

  import BusybodyWeb.IndicatorComponents

  alias Busybody.{Extractor, Search}

  # Web servers and proxies refuse addresses longer than about 8 kB.
  @max_address 7_500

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
            field={@form[:q]}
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
          <.filter title="Type" name="types[]" options={@type_options} checked={@types} />
          <.filter title="Verdict" name="verdicts[]" options={@verdict_options} checked={@verdicts} />
        </form>

        <div class="min-w-0 space-y-10">
          <section :if={@known_count > 0} id="known">
            <.section_title count={@known_count}>Known</.section_title>
            <.table id="known-rows" rows={@streams.known}>
              <:col :let={row} label="Indicator">
                <.link
                  navigate={~p"/indicators/#{row.observable.id}"}
                  class="break-all font-mono text-blue-700 hover:underline"
                >{row.observable.value}</.link>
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
                <span class="break-all font-mono">{row.match.raw}</span>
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

  attr :title, :string, required: true
  attr :name, :string, required: true
  attr :options, :list, required: true
  attr :checked, :list, required: true

  defp filter(assigns) do
    ~H"""
    <fieldset>
      <legend class="mb-2 text-sm font-semibold text-gray-600">{@title}</legend>
      <label
        :for={{value, label, count} <- @options}
        class="flex cursor-pointer items-center gap-3 py-1"
      >
        <input
          type="checkbox"
          name={@name}
          value={value}
          checked={value in @checked}
          class="size-4 accent-blue-700"
        />
        <span class="grow">{label}</span>
        <span class="text-gray-500">{count}</span>
      </label>
    </fieldset>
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
     |> stream_configure(:missing, dom_id: &"missing-#{&1.match.type}-#{&1.match.value}")}
  end

  @impl true
  def handle_params(params, _uri, socket) do
    q = query(params)
    matches = Extractor.extract(q)

    {:noreply,
     socket
     |> assign(form: to_form(%{"q" => q}, as: "search"), matches: matches)
     |> assign(summary: summary(q, matches))
     |> load(:all)}
  end

  defp query(%{"q" => q}) when is_binary(q), do: q
  defp query(_params), do: ""

  @impl true
  def handle_event("search", %{"search" => %{"q" => q}}, socket) do
    path = ~p"/?#{%{q: q}}"

    if byte_size(path) > @max_address do
      {:noreply, put_flash(socket, :error, "Too much text for one search. Paste fewer values.")}
    else
      {:noreply, socket |> clear_flash() |> push_patch(to: path)}
    end
  end

  def handle_event("filter", params, socket) do
    {:noreply, load(socket, {Map.get(params, "types", []), Map.get(params, "verdicts", [])})}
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
    |> assign(known_count: length(known), missing_count: length(missing))
    |> stream(:known, known, reset: true)
    |> stream(:missing, missing, reset: true)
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

  defp summary(_q, []),
    do: "No indicator found in this text. Separate the values with spaces, commas or new lines."

  defp summary(_q, matches) do
    types =
      matches
      |> Enum.map(& &1.type)
      |> count_types()
      |> Enum.map_join(", ", fn {label, count} -> "#{count} #{label}" end)

    "Found #{count(length(matches), "indicator")}: #{types}."
  end

  defp note(%{observable: observable, relation: relation, known_ips: known_ips}) do
    type_label(observable.type) <> relation(relation) <> known_ips(known_ips)
  end

  defp relation(:exact), do: ""
  defp relation({:contains, value}), do: " · contains #{value}"
  defp relation({:inside, value}), do: " · inside #{value}"

  defp known_ips(0), do: ""
  defp known_ips(count), do: " · #{count(count, "known IP")} inside"

  defp linked_to(reports) do
    case reports |> Enum.flat_map(&Enum.take(&1.labels, 2)) |> Enum.uniq() |> Enum.take(3) do
      [] -> "—"
      labels -> Enum.join(labels, ", ")
    end
  end
end
