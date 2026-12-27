defmodule BusybodyWeb.IndicatorComponents do
  @moduledoc "How types, verdicts, markings and reasons are shown."

  use Phoenix.Component

  import BusybodyWeb.CoreComponents

  alias Busybody.Intel.{Normalise, Observable}

  @type_labels %{
    ipv4: "IPv4",
    ipv6: "IPv6",
    ipv4_cidr: "CIDR",
    ipv6_cidr: "CIDR",
    domain: "Domain",
    url: "URL",
    email: "Email",
    md5: "MD5",
    sha1: "SHA-1",
    sha256: "SHA-256",
    sha512: "SHA-512"
  }

  def type_label(type), do: Map.fetch!(@type_labels, type)

  @doc "The value to show: defanged, so that no program turns it into a link."
  def display_value(%{type: type, value: value}), do: Defang.defang(type, value)

  def display_value(value) when is_binary(value) do
    {:ok, type, _normal, _tags} = Normalise.classify(value)
    Defang.defang(type, value)
  end

  attr :of, :map, required: true, doc: "anything with a type and a value"

  def indicator_value(assigns) do
    ~H"""
    <span class="inline-block min-w-48 break-all font-mono">{display_value(@of)}</span>
    <.copy_value of={@of} />
    """
  end

  attr :of, :map, required: true, doc: "anything with a type and a value"

  @doc "Copies the plain value."
  def copy_value(assigns) do
    ~H"""
    <button
      id={"copy-#{@of.type}-#{@of.value}"}
      type="button"
      phx-hook="Copy"
      data-copy={@of.value}
      class="cursor-pointer text-sm text-blue-700 hover:underline"
    >Copy</button>
    """
  end

  def verdict_label(:malicious), do: "Malicious"
  def verdict_label(:suspicious), do: "Suspicious"
  def verdict_label(:unknown), do: "Unknown"

  def tlp_label(:amber_strict), do: "TLP:AMBER+STRICT"
  def tlp_label(tlp), do: "TLP:" <> (tlp |> Atom.to_string() |> String.upcase())

  def reason_text({:confidence, source, confidence}),
    do: "#{source} reports it with confidence #{confidence}"

  def reason_text({:age, days, lost}), do: "Last reported #{count(days, "day")} ago: −#{lost}"

  def reason_text({:extra_sources, 1, bonus}), do: "1 more source reports it: +#{bonus}"

  def reason_text({:extra_sources, count, bonus}),
    do: "#{count} more sources report it: +#{bonus}"

  def count(1, noun), do: "1 #{noun}"
  def count(count, noun), do: "#{count} #{noun}s"

  attr :of, Observable, required: true, doc: "an observable from `Busybody.Intel.assess/2`"

  def verdict_badge(%{of: %Observable{false_positive: :marked}} = assigns) do
    ~H"""
    <.badge kind={:good}>False positive</.badge>
    <span class="text-sm text-gray-500">{@of.score}</span>
    """
  end

  def verdict_badge(assigns) do
    ~H"""
    <.badge kind={@of.verdict}>{verdict_label(@of.verdict)} · {@of.score}</.badge>
    <div :if={@of.false_positive == :contains} class="mt-1 text-sm text-gray-500">
      contains a false positive
    </div>
    """
  end

  attr :days, :list, required: true, doc: "a count for each day, the oldest first"

  def reports_chart(assigns) do
    assigns =
      assign(assigns, peak: Enum.max([1 | assigns.days]), width: length(assigns.days) * 10)

    ~H"""
    <svg
      id="reports-chart"
      viewBox={"0 0 #{@width} 50"}
      preserveAspectRatio="none"
      role="img"
      aria-label={"Reports per day: #{Enum.sum(@days)} in the last #{length(@days)} days"}
      class="h-20 w-full"
    >
      <%= for {count, index} <- Enum.with_index(@days) do %>
        <rect :if={count == 0} x={index * 10 + 1} y="49" width="8" height="1" class="fill-gray-300" />
        <rect
          :if={count > 0}
          x={index * 10 + 1}
          y={50 - 48 * count / @peak}
          width="8"
          height={48 * count / @peak}
          class="fill-red-700"
        />
      <% end %>
    </svg>
    """
  end
end
