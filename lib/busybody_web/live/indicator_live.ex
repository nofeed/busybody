defmodule BusybodyWeb.IndicatorLive do
  @moduledoc "Everything known about one indicator."

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents,
    only: [list_name: 1, new_token: 1, refusal_text: 1, rule: 1]

  import BusybodyWeb.IndicatorComponents
  import BusybodyWeb.SourceComponents, only: [about: 1, excerpt: 1, sentence: 1]

  alias Busybody.{Allowlist, Blocklists, Intel}

  @chart_days 60
  @max_record 100_000

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <nav class="mb-6 text-gray-600">
        <.link navigate={~p"/"} class="text-blue-700 hover:underline">Search</.link>
        › {type_label(@observable.type)}
      </nav>

      <div class="rounded-xl border border-gray-200 bg-white p-6 sm:p-8">
        <div class="flex flex-wrap items-start justify-between gap-6">
          <div class="min-w-0">
            <h1 id="indicator-value" class="break-all font-mono text-2xl font-semibold sm:text-4xl">
              {display_value(@observable)}
            </h1>
            <p class="mt-1 text-gray-600">
              {type_label(@observable.type)} · <.copy_value of={@observable} />
            </p>
            <div :if={@siblings != []} id="same-file" class="mt-3 text-sm">
              <h2 class="text-gray-600">Other hashes of the same file</h2>
              <p :for={sibling <- @siblings}>
                {type_label(sibling.type)} <.indicator_link of={sibling} />
              </p>
            </div>
          </div>
          <div class="flex flex-wrap items-start gap-3">
            <.button
              :if={!@false_positive and !@allowed_by and @asking != :block}
              id="ask-block"
              variant="primary"
              phx-click="ask_block"
            >
              Block it
            </.button>
            <.button
              :if={!@false_positive and !match?({:false_positive, _question}, @asking)}
              id="ask-false-positive"
              phx-click="ask_false_positive"
              phx-disable-with="Checking…"
            >
              Mark false positive
            </.button>
          </div>
        </div>

        <div :if={@asking == :block} id="block-question" class="mt-6 rounded-xl bg-blue-50 p-4">
          <.form
            :if={@blocklists != []}
            for={@add_form}
            id="add-to-blocklist"
            phx-submit="add_to_blocklist"
          >
            <p>It will always be on this list, whatever its score becomes.</p>
            <div class="mt-3 flex flex-wrap items-start gap-3">
              <.input
                field={@add_form[:blocklist_id]}
                type="select"
                aria-label="Blocklist"
                options={for blocklist <- @blocklists, do: {blocklist.name, blocklist.id}}
              />
              <.button variant="primary" phx-disable-with="Blocking…">Block it</.button>
              <.button type="button" phx-click="cancel">Cancel</.button>
            </div>
          </.form>
          <.form
            :if={@blocklists == []}
            for={@new_form}
            id="block-on-new-list"
            phx-submit="block_on_new_list"
          >
            <p>
              There is no blocklist yet. This makes one that holds only the values you add, starting with
              this one, at an address for your firewall. Nothing is blocked until the firewall reads it.
            </p>
            <div class="mt-3 flex flex-wrap items-start gap-3">
              <.list_name form={@new_form} />
              <.button variant="primary" phx-disable-with="Making…">Make the list and block it</.button>
              <.button type="button" phx-click="cancel">Cancel</.button>
            </div>
          </.form>
        </div>

        <div :if={@made} class="mt-6">
          <.new_token blocklist={@made.blocklist} token={@made.token} />
        </div>

        <div
          :if={match?({:false_positive, _question}, @asking)}
          id="false-positive-question"
          class="mt-6 flex flex-wrap items-center justify-between gap-4 rounded-xl bg-amber-50 p-4 text-amber-900"
        >
          <p>{elem(@asking, 1)} Go on?</p>
          <div class="flex gap-3">
            <.button
              id="mark-false-positive"
              variant="primary"
              phx-click="mark_false_positive"
              phx-disable-with="Marking…"
            >
              Mark false positive
            </.button>
            <.button id="cancel-false-positive" phx-click="cancel">Cancel</.button>
          </div>
        </div>

        <p
          :if={@allowed_by}
          id="allowed-by"
          class="mt-6 rounded-xl bg-blue-50 p-4 text-blue-900"
        >
          <strong>Never blocked.</strong>
          {@allowed_by.name} is on the
          <.link navigate={~p"/allowlist"} class="underline">“Never block” list</.link>
          with {display_value(@allowed_by)}.
        </p>

        <div
          :if={@false_positive}
          id="false-positive"
          class="mt-6 flex flex-wrap items-center justify-between gap-4 rounded-xl bg-green-50 p-4 text-green-900"
        >
          <p>
            <strong>False positive.</strong>
            {marked_by(@false_positive)} on
            <.local_time id="marked-at" at={@false_positive.inserted_at} format="exact" />. It is off
            every blocklist, and so is any network that contains it.
          </p>
          <.button
            id="unmark-false-positive"
            phx-click="unmark_false_positive"
            phx-disable-with="Undoing…"
          >
            Undo
          </.button>
        </div>

        <div class="mt-6 grid gap-8 lg:grid-cols-[2fr_3fr]">
          <div
            id="verdict"
            class={[
              "rounded-xl p-6",
              verdict_class(if(@false_positive, do: :unknown, else: @observable.verdict))
            ]}
          >
            <p :if={@false_positive} class="text-xl font-semibold">
              False positive. The sources still score it {@observable.score}.
            </p>
            <p :if={!@false_positive} class="flex items-baseline gap-4">
              <span class="font-display text-5xl font-bold">{@observable.score}</span>
              <span class="text-xl font-semibold">{verdict_label(@observable.verdict)}</span>
            </p>
            <p :if={!@false_positive and @observable.false_positive == :contains} class="mt-3">
              It contains a false positive, so it is on no blocklist.
            </p>
            <p id="why" class="mt-3">{@why}</p>
            <h2 class="mt-3 text-sm font-semibold">Why {@observable.score}</h2>
            <ul class="mt-2 list-disc space-y-1 pl-5">
              <li :for={reason <- @reasons}>{reason_text(reason)}</li>
              <li :if={@reasons == []}>Every report about it has expired</li>
            </ul>
          </div>

          <div class="min-w-0">
            <dl class="grid gap-6 sm:grid-cols-2 xl:grid-cols-3">
              <.fact title="First seen">
                <.local_time id="first-seen" at={@observable.first_seen} format="exact" />
              </.fact>
              <.fact title="Last seen">
                <.local_time id="last-seen" at={@observable.last_seen} format="exact" />
              </.fact>
              <.fact title="Expires">
                <.local_time id="expires" at={@observable.expires_at} format="exact" />
              </.fact>
              <.fact title="Marking">
                <span class="rounded bg-gray-900 px-2 py-1 text-sm text-white">
                  {tlp_label(@observable.tlp)}
                </span>
              </.fact>
              <.fact title="On blocklists">
                <span id="on-blocklists">
                  <.link
                    :for={blocklist <- @by_filter}
                    navigate={~p"/blocklists/#{blocklist}"}
                    class="block text-blue-700 hover:underline"
                  >{blocklist.name}</.link>
                  <span :for={rule <- @rules} class="block">
                    <.rule of={rule} />
                    <span :if={unserved?(rule, @unserved)} class="font-normal text-gray-500">(not served)</span>
                  </span>
                  <span :if={@by_filter == [] and @rules == []} class="font-normal text-gray-500">None</span>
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
          <p class="min-w-36 text-sm text-gray-600">{report.source |> about() |> sentence()}</p>
        </:col>
        <:col :let={report} label="Says">
          {report |> says() |> excerpt()}
          <p :if={report.partial} id={"report-#{report.id}-partial"} class="text-sm text-gray-600">
            Only together with another condition, so never blocked on this report alone
          </p>
          <button
            id={"show-record-#{report.id}"}
            type="button"
            phx-click="show_record"
            phx-value-id={report.id}
            class="block cursor-pointer whitespace-nowrap text-sm text-blue-700 hover:underline"
          >
            Show record
          </button>
        </:col>
        <:col :let={report} label="Confidence">{report.confidence}</:col>
        <:col :let={report} label="Marking">{tlp_label(report.tlp)}</:col>
        <:col :let={report} label="First seen">
          <.local_time id={"report-#{report.id}-first"} at={report.first_seen} format="exact" />
        </:col>
        <:col :let={report} label="Last seen">
          <.local_time id={"report-#{report.id}-last"} at={report.last_seen} format="exact" />
        </:col>
        <:col :let={report} label="Expires">
          <span :if={report.source.withdrawn_at}>Source withdrawn, does not count since</span>
          <span :if={!report.source.withdrawn_at and report.left_at}>No longer on this list since</span>
          <.local_time id={"report-#{report.id}-expires"} at={report.expires_at} format="exact" />
        </:col>
      </.table>

      <section
        :if={@record}
        id="record"
        phx-mounted={JS.focus()}
        tabindex="-1"
        class="mt-6 rounded-xl border border-gray-200 bg-white p-5"
      >
        <div class="flex items-center justify-between gap-3">
          <h2 class="text-lg font-semibold">What {@record.source} sent</h2>
          <.button id="hide-record" phx-click="hide_record">Close</.button>
        </div>
        <p :if={@record.cut?} class="mt-1 text-gray-600">
          Only the first {@max_record} characters: the record is longer.
        </p>
        <pre class="mt-3 max-h-96 overflow-auto whitespace-pre-wrap break-all font-mono text-sm">{@record.text}</pre>
      </section>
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
    case Intel.get_observable(id) do
      nil ->
        {:ok, socket |> put_flash(:error, "That indicator is gone.") |> push_navigate(to: ~p"/")}

      observable ->
        {:ok, load(socket, observable)}
    end
  end

  defp load(socket, observable) do
    now = DateTime.utc_now()
    [{observable, reasons}] = Intel.assess([observable], now)

    socket
    |> assign(
      page_title: display_value(observable),
      observable: observable,
      reasons: reasons,
      why: why(observable, reasons, now),
      days: Intel.reports_per_day(observable, DateTime.to_date(now), @chart_days),
      add_form: to_form(%{}, as: "add"),
      new_form: to_form(%{"name" => "Blocked by hand"}, as: "new"),
      made: nil,
      siblings: Intel.siblings(observable),
      record: nil,
      max_record: @max_record
    )
    |> load_decisions()
  end

  defp load_decisions(socket) do
    %{current_scope: scope, observable: %{type: type, value: value} = observable} = socket.assigns

    allowed_by = Allowlist.covering(type, value)
    entries = Map.get(Blocklists.entries_for([observable]), {type, value}, [])
    included = for %{kind: :include} = entry <- entries, do: entry.blocklist_id
    serving = Blocklists.list_with(scope, observable, DateTime.utc_now())

    assign(socket,
      asking: nil,
      blocklists: Blocklists.list(scope),
      false_positive: Intel.get_false_positive(scope, observable),
      allowed_by: allowed_by,
      by_filter: Enum.reject(serving, &(&1.id in included)),
      rules: entries ++ List.wrap(allowed_by),
      unserved: included -- Enum.map(serving, & &1.id)
    )
  end

  @impl true
  def handle_event("show_record", %{"id" => id}, socket) do
    report = Enum.find(socket.assigns.observable.source_reports, &(to_string(&1.id) == id))
    {:noreply, assign(socket, record: report && record(report))}
  end

  def handle_event("hide_record", _params, socket), do: {:noreply, assign(socket, record: nil)}

  def handle_event("ask_false_positive", _params, socket) do
    %{current_scope: scope, observable: observable} = socket.assigns
    now = DateTime.utc_now()

    question =
      question(
        length(Blocklists.list_with(scope, observable, now)),
        Blocklists.count_networks_around(scope, observable, now)
      )

    {:noreply, assign(socket, asking: {:false_positive, question})}
  end

  def handle_event("ask_block", _params, socket) do
    case Map.values(Blocklists.refusals([socket.assigns.observable])) do
      [] -> {:noreply, socket |> clear_flash() |> assign(asking: :block)}
      [refusal] -> {:noreply, put_flash(socket, :error, refusal_text(refusal))}
    end
  end

  def handle_event("cancel", _params, socket), do: {:noreply, assign(socket, asking: nil)}

  def handle_event("mark_false_positive", _params, socket) do
    :ok = Intel.mark_false_positive(socket.assigns.current_scope, socket.assigns.observable)
    {:noreply, socket |> clear_flash() |> load_decisions()}
  end

  def handle_event("unmark_false_positive", _params, socket) do
    :ok = Intel.unmark_false_positive(socket.assigns.current_scope, socket.assigns.observable)
    {:noreply, load_decisions(socket)}
  end

  def handle_event("add_to_blocklist", %{"add" => %{"blocklist_id" => id}}, socket) do
    %{current_scope: scope, observable: observable} = socket.assigns
    blocklist = Blocklists.get!(scope, id)
    entry = Map.take(observable, [:type, :value])

    case Blocklists.put_entries(scope, blocklist, :include, [entry]) do
      :ok ->
        {:noreply,
         socket |> put_flash(:info, "It is now always on #{blocklist.name}.") |> load_decisions()}

      {:error, refusal} ->
        {:noreply, socket |> put_flash(:error, refusal_text(refusal)) |> load_decisions()}
    end
  end

  def handle_event("block_on_new_list", %{"new" => %{"name" => name} = params}, socket) do
    %{current_scope: scope, observable: observable} = socket.assigns

    case Blocklists.create_with(scope, name, [Map.take(observable, [:type, :value])]) do
      {:ok, blocklist, token} ->
        {:noreply,
         socket |> assign(made: %{blocklist: blocklist, token: token}) |> load_decisions()}

      {:error, %Ecto.Changeset{errors: errors}} ->
        form = to_form(params, as: "new", errors: errors, action: :insert)
        {:noreply, assign(socket, new_form: form)}

      {:error, refusal} ->
        {:noreply, socket |> put_flash(:error, refusal_text(refusal)) |> load_decisions()}
    end
  end

  # A feed can name live malware anywhere in its record, so the whole text is defanged.
  defp record(report) do
    text = report |> Intel.record() |> :json.format(&json/3) |> IO.iodata_to_binary()

    %{
      source: report.source.name,
      text: text |> String.slice(0, @max_record) |> Defang.defang(),
      cut?: String.length(text) > @max_record
    }
  end

  defp json(nil, _encode, _state), do: "null"
  defp json(value, encode, state), do: :json.format_value(value, encode, state)

  # The first reason names the surest source.
  defp why(observable, [], _now), do: "No source reports this #{noun(observable.type)} now."

  defp why(observable, [{:confidence, surest, _confidence} | _reasons], now) do
    reports = Enum.filter(observable.source_reports, &DateTime.after?(&1.expires_at, now))
    source = Enum.find_value(reports, &(&1.source.name == surest && &1.source))
    which = "#{surest}, which #{about(source)}"

    case length(reports) do
      1 -> "One source reports this #{noun(observable.type)}: #{which}."
      count -> "#{count} sources report this #{noun(observable.type)}. The surest is #{which}."
    end
  end

  defp noun(type) when type in [:ipv4, :ipv6], do: "address"
  defp noun(type) when type in [:ipv4_cidr, :ipv6_cidr], do: "network"
  defp noun(type) when type in [:md5, :sha1, :sha256, :sha512], do: "file"
  defp noun(:email), do: "email address"
  defp noun(:url), do: "URL"
  defp noun(:domain), do: "domain"

  defp question(0, 0), do: "It is on no blocklist now, and this keeps it off all of them."
  defp question(lists, 0), do: "This takes it off #{count(lists, "blocklist")}."

  defp question(lists, networks),
    do:
      "This takes it off #{count(lists, "blocklist")}, and with it " <>
        "#{count(networks, "network")} that would block it too."

  defp unserved?(%Blocklists.Entry{kind: :include, blocklist_id: id}, unserved),
    do: id in unserved

  defp unserved?(_rule, _unserved), do: false

  defp marked_by(%{user: %{email: email}}), do: "Marked by #{email}"
  defp marked_by(%{user: nil}), do: "Marked by a deleted user"

  defp verdict_class(:malicious), do: "bg-red-50 text-red-900"
  defp verdict_class(:suspicious), do: "bg-amber-50 text-amber-900"
  defp verdict_class(:unknown), do: "bg-gray-100 text-gray-800"

  defp says(%{description: description}) when is_binary(description), do: description
  defp says(%{labels: [_ | _] = labels}), do: Enum.join(labels, ", ")
  defp says(%{left_at: %DateTime{}}), do: "Was on its list"
  defp says(_report), do: "On its list"
end
