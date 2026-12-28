defmodule BusybodyWeb.SourceLive.Show do
  @moduledoc "One source and its last runs: what each found, rejected and skipped, or why it failed."

  use BusybodyWeb, :live_view

  import BusybodyWeb.SourceComponents

  alias Busybody.Sources
  alias Busybody.Sources.{FetchRun, Source}

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        {@source.name}
        <:subtitle>{kind(@source)}, every {every(@source.interval_minutes)}</:subtitle>
        <:actions>
          <.button id="edit-source" navigate={~p"/sources/#{@source}/edit"}>Edit</.button>
        </:actions>
      </.header>

      <section
        :if={Source.host(@source.config["url"]) == "www.spamhaus.org"}
        id="credit"
        class="mb-4 rounded-xl border border-gray-200 bg-white p-5"
      >
        <p>
          This list is from <a
            href="https://www.spamhaus.org/blocklists/do-not-route-or-peer/"
            class="text-blue-700 hover:underline"
          >The Spamhaus Project</a>.
        </p>
        <p :for={line <- (@source.cursor || %{})["header"] || []} class="mt-1 text-sm text-gray-600">
          {line}
        </p>
      </section>

      <p :if={@runs == []} id="no-runs" class="text-gray-600">It has not run yet.</p>

      <section
        :for={run <- @runs}
        id={"run-#{run.id}"}
        class="mb-4 rounded-xl border border-gray-200 bg-white p-5"
      >
        <div class="flex items-center justify-between">
          <.local_time id={"run-#{run.id}-at"} at={run.started_at} format="ago" />
          <span class="font-semibold">{run_status(run)}</span>
        </div>
        <p :if={run.error} class="mt-2 text-red-700">{run_failure(@source, run.error)}</p>
        <p :if={run.status == :ok and FetchRun.all_rejected?(run)} class="mt-2 text-gray-700">
          Nothing was stored: every record was rejected.
        </p>
        <p
          :if={@source.whole_list and run.status == :ok and FetchRun.empty?(run)}
          class="mt-2 text-gray-700"
        >
          The list was empty. That can be a mistake, so nothing was taken off it.
        </p>
        <p :if={run.shrunk_to} class="mt-2 text-gray-700">
          It had {run.shrunk_to} values, when {run.shrunk_from} counted. {if run.left,
            do: "An admin accepted the smaller list.",
            else: "That can be a mistake, so nothing was taken off the list."}
        </p>
        <dl class="mt-3 grid grid-cols-3 gap-3 sm:grid-cols-6">
          <div :for={{label, count} <- counts(run)}>
            <dt class="text-sm text-gray-600">{label}</dt>
            <dd class="text-lg font-semibold">{count}</dd>
          </div>
        </dl>
        <.breakdown
          :if={run.rejections != %{}}
          id={"run-#{run.id}-rejections"}
          title="Rejected, by reason"
          rows={Enum.sort(run.rejections)}
        />
        <.breakdown
          :if={run.by_type != %{}}
          id={"run-#{run.id}-types"}
          title="STIX objects skipped or rejected, by type"
          rows={
            for {type, kinds} <- Enum.sort(run.by_type),
                {kind, count} <- Enum.sort(kinds),
                do: {"#{type}, #{kind}", count}
          }
        />
      </section>
    </Layouts.app>
    """
  end

  attr :id, :string, required: true
  attr :title, :string, required: true
  attr :rows, :list, required: true

  defp breakdown(assigns) do
    ~H"""
    <div id={@id} class="mt-3">
      <h3 class="text-sm font-semibold text-gray-700">{@title}</h3>
      <ul class="mt-1 text-sm">
        <li :for={{label, count} <- @rows}>{excerpt(label)}: {count}</li>
      </ul>
    </div>
    """
  end

  @impl true
  def mount(%{"id" => id}, _session, socket) do
    case Sources.get(String.to_integer(id)) do
      %Source{} = source ->
        runs = Sources.recent_runs(socket.assigns.current_scope, source)
        {:ok, assign(socket, page_title: source.name, source: source, runs: runs)}

      nil ->
        {:ok,
         socket |> put_flash(:error, "That source is gone.") |> push_navigate(to: ~p"/sources")}
    end
  end

  defp run_status(%FetchRun{status: :ok}), do: "Done"
  defp run_status(%FetchRun{status: :running}), do: "Running"
  defp run_status(%FetchRun{status: :rate_limited}), do: "Rate limited"
  defp run_status(%FetchRun{status: :failed}), do: "Failed"

  defp counts(%FetchRun{} = run) do
    [
      {"New", run.new},
      {"Updated", run.updated},
      {"Unchanged", run.unchanged},
      {"Rejected", run.rejected},
      {"Skipped", run.skipped},
      {"Without STIX id", run.without_stix_id}
    ] ++ if(run.left, do: [{"Left the list", run.left}], else: [])
  end
end
