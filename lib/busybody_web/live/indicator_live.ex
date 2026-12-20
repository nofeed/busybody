defmodule BusybodyWeb.IndicatorLive do
  @moduledoc "Everything known about one indicator."

  use BusybodyWeb, :live_view

  import BusybodyWeb.IndicatorComponents

  alias Busybody.Intel

  @chart_days 60

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <nav class="mb-6 text-gray-600">
        <.link navigate={~p"/"} class="text-blue-700 hover:underline">Search</.link>
        › {type_label(@observable.type)}
      </nav>

      <div class="rounded-xl border border-gray-200 bg-white p-6 sm:p-8">
        <h1 id="indicator-value" class="break-all font-mono text-2xl font-semibold sm:text-4xl">
          {@observable.value}
        </h1>
        <p class="mt-1 text-gray-600">{type_label(@observable.type)}</p>

        <div class="mt-6 grid gap-8 lg:grid-cols-[2fr_3fr]">
          <div id="verdict" class={["rounded-xl p-6", verdict_class(@observable.verdict)]}>
            <p class="flex items-baseline gap-4">
              <span class="font-display text-5xl font-bold">{@observable.score}</span>
              <span class="text-xl font-semibold">{verdict_label(@observable.verdict)}</span>
            </p>
            <h2 class="mt-3 text-sm font-semibold">Why {@observable.score}</h2>
            <ul class="mt-2 list-disc space-y-1 pl-5">
              <li :for={reason <- @reasons}>{reason_text(reason)}</li>
              <li :if={@reasons == []}>Every report about it has expired</li>
            </ul>
          </div>

          <div class="min-w-0">
            <dl class="grid grid-cols-2 gap-6 sm:grid-cols-4">
              <.fact title="First seen">
                <.local_time id="first-seen" at={@observable.first_seen} format="date" />
              </.fact>
              <.fact title="Last seen">
                <.local_time id="last-seen" at={@observable.last_seen} format="date" />
              </.fact>
              <.fact title="Expires">
                <.local_time id="expires" at={@observable.expires_at} format="date" />
              </.fact>
              <.fact title="Marking">
                <span class="rounded bg-gray-900 px-2 py-1 text-sm text-white">
                  {tlp_label(@observable.tlp)}
                </span>
              </.fact>
            </dl>
            <p class="mt-8 mb-2 text-sm text-gray-600">
              Reports per day, last {length(@days)} days
            </p>
            <.reports_chart days={@days} />
          </div>
        </div>
      </div>

      <h2 class="mt-10 mb-3 text-xl font-semibold">What each source says</h2>
      <.table id="source-reports" rows={@observable.source_reports} row_id={&"report-#{&1.id}"}>
        <:col :let={report} label="Source">
          <span class="font-semibold">{report.source.name}</span>
        </:col>
        <:col :let={report} label="Says">{says(report)}</:col>
        <:col :let={report} label="Confidence">{report.confidence}</:col>
        <:col :let={report} label="Marking">{tlp_label(report.tlp)}</:col>
        <:col :let={report} label="Expires">
          <.local_time id={"report-#{report.id}-expires"} at={report.expires_at} format="date" />
        </:col>
      </.table>
    </Layouts.app>
    """
  end

  attr :title, :string, required: true
  slot :inner_block, required: true

  defp fact(assigns) do
    ~H"""
    <div>
      <dt class="text-sm text-gray-600">{@title}</dt>
      <dd class="mt-1 font-semibold">{render_slot(@inner_block)}</dd>
    </div>
    """
  end

  @impl true
  def mount(%{"id" => id}, _session, socket) do
    now = DateTime.utc_now()
    [{observable, reasons}] = Intel.assess([Intel.get_observable!(id)], now)

    {:ok,
     assign(socket,
       page_title: observable.value,
       observable: observable,
       reasons: reasons,
       days: Intel.reports_per_day(observable, DateTime.to_date(now), @chart_days)
     )}
  end

  defp verdict_class(:malicious), do: "bg-red-50 text-red-900"
  defp verdict_class(:suspicious), do: "bg-amber-50 text-amber-900"
  defp verdict_class(:unknown), do: "bg-gray-100 text-gray-800"

  defp says(%{description: description}) when is_binary(description), do: description
  defp says(%{labels: [_ | _] = labels}), do: Enum.join(labels, ", ")
  defp says(_report), do: "On its list"
end
