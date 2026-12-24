defmodule BusybodyWeb.SourceLive.Form do
  @moduledoc """
  Adds or changes a source. Its fields come from the connector's `config_schema/0`. Secrets are
  write-only: the page only says whether one is set.
  """

  use BusybodyWeb, :live_view

  alias Busybody.Sources
  alias Busybody.Sources.{Connector, Source}

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        {@page_title}
        <:subtitle>A new source starts turned off. Turn it on from the list.</:subtitle>
      </.header>

      <.form
        for={@form}
        id="source-form"
        phx-change="validate"
        phx-submit="save"
        class="max-w-xl"
      >
        <.input field={@form[:name]} label="Name" />
        <.input field={@form[:interval_minutes]} type="number" label="Fetch every (minutes)" />
        <.input field={@form[:confidence]} type="number" label="Confidence (0–100)" />
        <.setting
          :for={field <- @settings}
          field={field}
          value={@params[field.key]}
          set?={is_map_key(@source.secrets || %{}, field.key)}
        />
        <.error :for={msg <- @config_errors}>{msg}</.error>
        <div class="mt-6 flex gap-3">
          <.button id="save-source" variant="primary" phx-disable-with="Saving…">Save</.button>
          <.button id="cancel-source" navigate={~p"/sources"}>Cancel</.button>
        </div>
      </.form>
    </Layouts.app>
    """
  end

  attr :field, :map, required: true
  attr :value, :any, required: true
  attr :set?, :boolean, required: true

  defp setting(%{field: %{secret: true}} = assigns) do
    ~H"""
    <.input
      id={"source_#{@field.key}"}
      name={"source[#{@field.key}]"}
      type="password"
      value=""
      autocomplete="off"
      label={"#{@field.label} (#{if @set?, do: "set", else: "not set"})"}
    />
    <p id={"#{@field.key}-hint"} class="-mt-2 mb-3 text-sm text-gray-600">
      Leave it empty to keep the stored one. A URL on another host clears it.
    </p>
    """
  end

  defp setting(%{field: %{options: options}} = assigns) do
    assigns = assign(assigns, options: options)

    ~H"""
    <.input
      id={"source_#{@field.key}"}
      name={"source[#{@field.key}]"}
      type="select"
      options={@options}
      value={@value}
      label={@field.label}
    />
    """
  end

  defp setting(assigns) do
    assigns = assign(assigns, type: if(assigns.field[:integer], do: "number", else: "text"))

    ~H"""
    <.input
      id={"source_#{@field.key}"}
      name={"source[#{@field.key}]"}
      type={@type}
      value={@value}
      label={@field.label}
    />
    """
  end

  @impl true
  def mount(%{"kind" => kind}, _session, socket) do
    if kind in Sources.addable() do
      connector = Connector.module(kind)
      source = %Source{connector: kind, interval_minutes: connector.default_interval()}
      {:ok, socket |> assign(page_title: "Add a #{connector.kind()} source") |> start(source)}
    else
      {:ok, socket |> put_flash(:error, "Sources of this kind can't be added.") |> back()}
    end
  end

  def mount(%{"id" => id}, _session, socket) do
    case Sources.get(String.to_integer(id)) do
      %Source{} = source ->
        {:ok, socket |> assign(page_title: "Edit #{source.name}") |> start(source)}

      nil ->
        {:ok, socket |> put_flash(:error, "That source is gone.") |> back()}
    end
  end

  @impl true
  def handle_event("validate", %{"source" => params}, socket) do
    changeset = Source.changeset(socket.assigns.source, params)
    {:noreply, show(socket, params, Map.put(changeset, :action, :validate))}
  end

  def handle_event("save", %{"source" => params}, socket) do
    case save(socket.assigns.current_scope, socket.assigns.source, params) do
      {:ok, source} ->
        {:noreply, socket |> put_flash(:info, "#{source.name} is saved.") |> back()}

      {:error, %Ecto.Changeset{} = changeset} ->
        {:noreply, show(socket, params, changeset)}

      {:error, :stale} ->
        {:noreply,
         put_flash(
           socket,
           :error,
           "Somebody changed this source's feed meanwhile. Open it again."
         )}

      {:error, :not_found} ->
        {:noreply, socket |> put_flash(:error, "That source is gone.") |> back()}
    end
  end

  defp save(scope, %Source{id: nil, connector: kind}, params),
    do: Sources.create(scope, kind, params)

  defp save(scope, %Source{id: id}, params), do: Sources.update(scope, id, params)

  defp start(socket, %Source{} = source) do
    settings = Connector.module(source.connector).config_schema()

    socket
    |> assign(source: source, settings: settings)
    |> show(source.config, Ecto.Changeset.change(source))
  end

  defp show(socket, params, changeset) do
    config_errors =
      if changeset.action,
        do: for({:config, {msg, _opts}} <- changeset.errors, do: msg),
        else: []

    assign(socket,
      params: params,
      form: to_form(changeset, as: :source),
      config_errors: config_errors
    )
  end

  defp back(socket), do: push_navigate(socket, to: ~p"/sources")
end
