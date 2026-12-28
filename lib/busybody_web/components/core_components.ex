defmodule BusybodyWeb.CoreComponents do
  @moduledoc "The building blocks of the pages: buttons, inputs, tables, badges and times."

  use Phoenix.Component
  use Gettext, backend: BusybodyWeb.Gettext

  alias Phoenix.HTML.Form
  alias Phoenix.LiveView.JS

  @doc """
  Renders flash notices.

  ## Examples

      <.flash kind={:info} flash={@flash} />
      <.flash
        id="welcome-back"
        kind={:info}
        phx-mounted={show("#welcome-back") |> JS.remove_attribute("hidden")}
        hidden
      >
        Welcome Back!
      </.flash>
  """
  attr :id, :string, doc: "the optional id of flash container"
  attr :flash, :map, default: %{}, doc: "the map of flash messages to display"
  attr :title, :string, default: nil
  attr :kind, :atom, values: [:info, :error], doc: "used for styling and flash lookup"
  attr :rest, :global, doc: "the arbitrary HTML attributes to add to the flash container"

  slot :inner_block, doc: "the optional inner block that renders the flash message"

  def flash(assigns) do
    assigns = assign_new(assigns, :id, fn -> "flash-#{assigns.kind}" end)

    ~H"""
    <div
      :if={msg = render_slot(@inner_block) || Phoenix.Flash.get(@flash, @kind)}
      id={@id}
      phx-click={JS.push("lv:clear-flash", value: %{key: @kind}) |> hide("##{@id}")}
      role="alert"
      class="fixed top-20 right-4 z-50"
      {@rest}
    >
      <div class={[
        "flex w-80 items-start gap-3 rounded-lg border bg-white p-4 shadow-lg sm:w-96",
        @kind == :info && "border-blue-200 text-blue-900",
        @kind == :error && "border-red-200 text-red-900"
      ]}>
        <.icon :if={@kind == :info} name="hero-information-circle" class="size-5 shrink-0" />
        <.icon :if={@kind == :error} name="hero-exclamation-circle" class="size-5 shrink-0" />
        <div>
          <p :if={@title} class="font-semibold">{@title}</p>
          <p>{msg}</p>
        </div>
        <div class="flex-1" />
        <button type="button" class="group self-start cursor-pointer" aria-label={gettext("close")}>
          <.icon name="hero-x-mark" class="size-5 opacity-40 group-hover:opacity-70" />
        </button>
      </div>
    </div>
    """
  end

  @doc """
  Renders a button with navigation support.

  ## Examples

      <.button>Send!</.button>
      <.button phx-click="go" variant="primary">Send!</.button>
      <.button navigate={~p"/"}>Home</.button>
  """
  attr :rest, :global, include: ~w(href navigate patch method download name value type disabled)
  attr :class, :any, default: nil, doc: "classes to add"
  attr :variant, :string, values: ~w(primary secondary), default: "secondary"
  slot :inner_block, required: true

  def button(%{rest: rest} = assigns) do
    variants = %{
      "primary" => "border-blue-700 bg-blue-700 text-white hover:bg-blue-800",
      "secondary" => "border-gray-300 bg-white text-gray-900 hover:bg-gray-50"
    }

    assigns =
      assign(assigns, :class, [
        "inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg border px-4 py-2",
        "font-semibold transition-colors disabled:cursor-wait disabled:opacity-60",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700",
        Map.fetch!(variants, assigns.variant),
        assigns.class
      ])

    if rest[:href] || rest[:navigate] || rest[:patch] do
      ~H"""
      <.link class={@class} {@rest}>
        {render_slot(@inner_block)}
      </.link>
      """
    else
      ~H"""
      <button class={@class} {@rest}>
        {render_slot(@inner_block)}
      </button>
      """
    end
  end

  @doc """
  Renders an input with label and error messages.

  A `Phoenix.HTML.FormField` may be passed as argument,
  which is used to retrieve the input name, id, and values.
  Otherwise all attributes may be passed explicitly.

  ## Types

  This function accepts all HTML input types, considering that:

    * You may also set `type="select"` to render a `<select>` tag

    * `type="checkbox"` is used exclusively to render boolean values

    * For live file uploads, see `Phoenix.Component.live_file_input/1`

  See https://developer.mozilla.org/en-US/docs/Web/HTML/Element/input
  for more information. Unsupported types, such as radio, are best
  written directly in your templates.

  ## Examples

  ```heex
  <.input field={@form[:email]} type="email" />
  <.input name="my-input" errors={["oh no!"]} />
  ```

  ## Select type

  When using `type="select"`, you must pass the `options` and optionally
  a `value` to mark which option should be preselected.

  ```heex
  <.input field={@form[:user_type]} type="select" options={["Admin": "admin", "User": "user"]} />
  ```

  For more information on what kind of data can be passed to `options` see
  [`options_for_select`](https://phoenix-html.hexdocs.pm/Phoenix.HTML.Form.html#options_for_select/2).
  """
  attr :id, :any, default: nil
  attr :name, :any
  attr :label, :string, default: nil
  attr :value, :any

  attr :type, :string,
    default: "text",
    values: ~w(checkbox color date datetime-local email file month number password
               search select tel text textarea time url week hidden)

  attr :field, Phoenix.HTML.FormField,
    doc: "a form field struct retrieved from the form, for example: @form[:email]"

  attr :errors, :list, default: []
  attr :checked, :boolean, doc: "the checked flag for checkbox inputs"
  attr :prompt, :string, default: nil, doc: "the prompt for select inputs"
  attr :options, :list, doc: "the options to pass to Phoenix.HTML.Form.options_for_select/2"
  attr :multiple, :boolean, default: false, doc: "the multiple flag for select inputs"
  attr :class, :any, default: nil, doc: "classes to add to the input"

  attr :rest, :global,
    include: ~w(accept autocomplete capture cols disabled form list max maxlength min minlength
                multiple pattern placeholder readonly required rows size step)

  def input(%{field: %Phoenix.HTML.FormField{} = field} = assigns) do
    errors = if Phoenix.Component.used_input?(field), do: field.errors, else: []

    assigns
    |> assign(field: nil, id: assigns.id || field.id)
    |> assign(:errors, Enum.map(errors, &translate_error(&1)))
    |> assign_new(:name, fn -> if assigns.multiple, do: field.name <> "[]", else: field.name end)
    |> assign_new(:value, fn -> field.value end)
    |> input()
  end

  def input(%{type: "hidden"} = assigns) do
    ~H"""
    <input type="hidden" id={@id} name={@name} value={@value} {@rest} />
    """
  end

  def input(%{type: "checkbox"} = assigns) do
    assigns =
      assign_new(assigns, :checked, fn ->
        Form.normalize_value("checkbox", assigns[:value])
      end)

    ~H"""
    <div class="mb-3">
      <label for={@id}>
        <input
          type="hidden"
          name={@name}
          value="false"
          disabled={@rest[:disabled]}
          form={@rest[:form]}
        />
        <span class="flex items-center gap-2">
          <input
            type="checkbox"
            id={@id}
            name={@name}
            value="true"
            checked={@checked}
            class={["size-4 accent-blue-700", @class]}
            {@rest}
          />{@label}
        </span>
      </label>
      <.error :for={msg <- @errors}>{msg}</.error>
    </div>
    """
  end

  def input(%{type: "select"} = assigns) do
    ~H"""
    <div class="mb-3">
      <label for={@id}>
        <span :if={@label} class="mb-1 block text-sm font-medium text-gray-700">{@label}</span>
        <select
          id={@id}
          name={@name}
          class={[input_class(@errors), @class]}
          multiple={@multiple}
          {@rest}
        >
          <option :if={@prompt} value="">{@prompt}</option>
          {Form.options_for_select(@options, @value)}
        </select>
      </label>
      <.error :for={msg <- @errors}>{msg}</.error>
    </div>
    """
  end

  def input(%{type: "textarea"} = assigns) do
    ~H"""
    <div class="mb-3">
      <label for={@id}>
        <span :if={@label} class="mb-1 block text-sm font-medium text-gray-700">{@label}</span>
        <textarea
          id={@id}
          name={@name}
          class={[input_class(@errors), @class]}
          {@rest}
        >{Form.normalize_value("textarea", @value)}</textarea>
      </label>
      <.error :for={msg <- @errors}>{msg}</.error>
    </div>
    """
  end

  # All other inputs text, datetime-local, url, password, etc. are handled here...
  def input(assigns) do
    ~H"""
    <div class="mb-3">
      <label for={@id}>
        <span :if={@label} class="mb-1 block text-sm font-medium text-gray-700">{@label}</span>
        <input
          type={@type}
          name={@name}
          id={@id}
          value={Form.normalize_value(@type, @value)}
          class={[input_class(@errors), @class]}
          {@rest}
        />
      </label>
      <.error :for={msg <- @errors}>{msg}</.error>
    </div>
    """
  end

  @doc "Renders checkboxes that together give a list. Nothing checked sends a list of one empty string."
  attr :title, :string, required: true
  attr :name, :string, required: true
  attr :options, :list, required: true, doc: "tuples of a value, a label, and a count or nil"
  attr :checked, :list, required: true
  attr :errors, :list, default: []

  def checkbox_group(assigns) do
    ~H"""
    <fieldset>
      <legend class="mb-2 text-sm font-semibold text-gray-600">{@title}</legend>
      <input type="hidden" name={@name} value="" />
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
        <span :if={count} class="text-gray-500">{count}</span>
      </label>
      <.error :for={error <- @errors}>{translate_error(error)}</.error>
    </fieldset>
    """
  end

  defp input_class(errors) do
    [
      "block w-full rounded-lg border bg-white px-3 py-2 read-only:bg-gray-100",
      "focus:outline-2 focus:outline-blue-700",
      if(errors == [], do: "border-gray-300", else: "border-red-600")
    ]
  end

  @doc "Renders an error of a form: inputs use it, and so do errors that belong to no input."
  slot :inner_block, required: true

  def error(assigns) do
    ~H"""
    <p class="mt-1.5 flex gap-2 items-center text-sm text-red-700">
      <.icon name="hero-exclamation-circle" class="size-5" />
      {render_slot(@inner_block)}
    </p>
    """
  end

  @doc """
  Renders a header with title.
  """
  slot :inner_block, required: true
  slot :subtitle
  slot :actions

  def header(assigns) do
    ~H"""
    <header class={[@actions != [] && "flex items-center justify-between gap-6", "pb-4"]}>
      <div>
        <h1 class="font-display text-3xl font-bold sm:text-4xl">
          {render_slot(@inner_block)}
        </h1>
        <p :if={@subtitle != []} class="mt-2 text-gray-600">
          {render_slot(@subtitle)}
        </p>
      </div>
      <div class="flex-none">{render_slot(@actions)}</div>
    </header>
    """
  end

  @doc """
  Renders a table. The rows are a list or a stream.

  ## Examples

      <.table id="users" rows={@users}>
        <:col :let={user} label="id">{user.id}</:col>
        <:col :let={user} label="username">{user.username}</:col>
      </.table>
  """
  attr :id, :string, required: true
  attr :rows, :any, required: true
  attr :row_id, :any, default: nil, doc: "the function that gives a row of a list its id"

  slot :col, required: true do
    attr :label, :string
  end

  def table(%{rows: rows, row_id: row_id} = assigns) do
    assigns =
      case rows do
        %Phoenix.LiveView.LiveStream{} -> assign(assigns, stream: "stream")
        rows -> assign(assigns, stream: nil, rows: Enum.map(rows, &{row_id && row_id.(&1), &1}))
      end

    ~H"""
    <div class="overflow-x-auto rounded-xl border border-gray-200 bg-white">
      <table class="w-full text-left">
        <thead class="border-b border-gray-200 bg-gray-50 text-sm text-gray-600">
          <tr>
            <th :for={col <- @col} class="px-5 py-3 font-semibold">{col[:label]}</th>
          </tr>
        </thead>
        <tbody id={@id} phx-update={@stream} class="divide-y divide-gray-200">
          <tr :for={{id, row} <- @rows} id={id}>
            <td :for={col <- @col} class="px-5 py-3 has-[>input]:w-0">{render_slot(col, row)}</td>
          </tr>
        </tbody>
      </table>
    </div>
    """
  end

  @doc """
  A form to show again after it was submitted. Its fields get new ids, because the browser keeps
  what was typed in a field that the server did not change.
  """
  def empty_form(params, name),
    do: to_form(params, as: name, id: "#{name}-#{System.unique_integer([:positive])}")

  @doc "Renders a short status in a colour."
  attr :kind, :atom, values: [:malicious, :suspicious, :unknown, :good], required: true
  slot :inner_block, required: true

  def badge(assigns) do
    ~H"""
    <span class={[
      "inline-block rounded-full px-3 py-1 text-sm font-semibold whitespace-nowrap",
      @kind == :malicious && "bg-red-100 text-red-800",
      @kind == :suspicious && "bg-amber-100 text-amber-800",
      @kind == :unknown && "bg-gray-200 text-gray-700",
      @kind == :good && "bg-green-100 text-green-800"
    ]}>{render_slot(@inner_block)}</span>
    """
  end

  @doc """
  Renders a time: to the minute in UTC (`exact`), in days from now (`relative`), in minutes and hours
  since then (`ago`), or as the time of day in the time zone of the browser (`time`).

  Its title is the local time for `exact`, and the exact time for the others. Until the script has
  run, all of them show the exact time.
  """
  attr :id, :string, required: true
  attr :at, DateTime, required: true
  attr :format, :string, values: ~w(exact relative ago time), required: true

  def local_time(assigns) do
    assigns = assign(assigns, exact: Calendar.strftime(assigns.at, "%-d %b %Y, %H:%M UTC"))

    ~H"""
    <time
      id={@id}
      datetime={DateTime.to_iso8601(@at)}
      data-format={@format}
      phx-hook="LocalTime"
      title={@exact}
      class="whitespace-nowrap"
    >{@exact}</time>
    """
  end

  @doc """
  Renders a [Heroicon](https://heroicons.com).

  Heroicons come in three styles – outline, solid, and mini.
  By default, the outline style is used, but solid and mini may
  be applied by using the `-solid` and `-mini` suffix.

  You can customize the size and colors of the icons by setting
  width, height, and background color classes.

  Icons are extracted from the `deps/heroicons` directory and bundled within
  your compiled app.css by the plugin in `assets/vendor/heroicons.js`.

  ## Examples

      <.icon name="hero-x-mark" />
      <.icon name="hero-arrow-path" class="ml-1 size-3 motion-safe:animate-spin" />
  """
  attr :name, :string, required: true
  attr :class, :any, default: "size-4"

  def icon(%{name: "hero-" <> _} = assigns) do
    ~H"""
    <span class={[@name, @class]} />
    """
  end

  ## JS Commands

  def show(js \\ %JS{}, selector) do
    JS.show(js,
      to: selector,
      time: 300,
      transition:
        {"transition-all ease-out duration-300",
         "opacity-0 translate-y-4 sm:translate-y-0 sm:scale-95",
         "opacity-100 translate-y-0 sm:scale-100"}
    )
  end

  def hide(js \\ %JS{}, selector) do
    JS.hide(js,
      to: selector,
      time: 200,
      transition:
        {"transition-all ease-in duration-200", "opacity-100 translate-y-0 sm:scale-100",
         "opacity-0 translate-y-4 sm:translate-y-0 sm:scale-95"}
    )
  end

  @doc """
  Translates an error message using gettext.
  """
  def translate_error({msg, opts}) do
    # When using gettext, we typically pass the strings we want
    # to translate as a static argument:
    #
    #     # Translate the number of files with plural rules
    #     dngettext("errors", "1 file", "%{count} files", count)
    #
    # However the error messages in our forms and APIs are generated
    # dynamically, so we need to translate them by calling Gettext
    # with our gettext backend as first argument. Translations are
    # available in the errors.po file (as we use the "errors" domain).
    if count = opts[:count] do
      Gettext.dngettext(BusybodyWeb.Gettext, "errors", msg, msg, count, opts)
    else
      Gettext.dgettext(BusybodyWeb.Gettext, "errors", msg, opts)
    end
  end

  @doc """
  Translates the errors for a field from a keyword list of errors.
  """
  def translate_errors(errors, field) when is_list(errors) do
    for {^field, {msg, opts}} <- errors, do: translate_error({msg, opts})
  end
end
