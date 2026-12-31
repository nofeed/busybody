defmodule BusybodyWeb.IndicatorComponents do
  @moduledoc "How types, verdicts, markings and reasons are shown."

  use BusybodyWeb, :html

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

  attr :id_prefix, :string,
    default: "copy",
    doc: "another one where a page can show a value twice"

  def indicator_value(assigns) do
    ~H"""
    <span class="inline-block min-w-48 break-all font-mono">{display_value(@of)}</span>
    <.copy_value of={@of} id_prefix={@id_prefix} />
    """
  end

  attr :of, :map, required: true, doc: "anything with a type and a value"
  attr :id_prefix, :string, default: "copy"

  @doc "Copies the plain value."
  def copy_value(assigns) do
    ~H"""
    <button
      id={"#{@id_prefix}-#{@of.type}-#{@of.value}"}
      type="button"
      phx-hook="Copy"
      data-copy={@of.value}
      class="cursor-pointer text-sm text-blue-700 hover:underline"
    >Copy</button>
    """
  end

  attr :of, :map, required: true
  attr :target, :string, default: nil

  @doc "Links to an indicator. One that opens in a new tab says so."
  def indicator_link(assigns) do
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

  def verdict_label(:malicious), do: "Malicious"
  def verdict_label(:suspicious), do: "Suspicious"
  def verdict_label(:unknown), do: "Unknown"

  def tlp_label(:amber_strict), do: "TLP:AMBER+STRICT"
  def tlp_label(tlp), do: "TLP:" <> (tlp |> Atom.to_string() |> String.upcase())

  def reason_text({:confidence, source, confidence}),
    do: "#{source} reports it with confidence #{confidence}"

  def reason_text({:age, source, days, lost}),
    do: "#{source} last reported it #{count(days, "day")} ago: −#{lost}"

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

  attr :days, :list, required: true, doc: "each day with its count, the oldest first"

  def reports_chart(assigns) do
    counts = Enum.map(assigns.days, &elem(&1, 1))

    assigns =
      assign(assigns,
        total: Enum.sum(counts),
        peak: Enum.max([1 | counts]),
        width: length(counts) * 10,
        ends: for({day, _count} <- [hd(assigns.days), List.last(assigns.days)], do: day_text(day))
      )

    ~H"""
    <svg
      id="reports-chart"
      viewBox={"0 0 #{@width} 50"}
      preserveAspectRatio="none"
      role="img"
      aria-label={"Reports per day: #{@total} in the last #{length(@days)} days"}
      class="h-20 w-full"
    >
      <g :for={{{day, count}, index} <- Enum.with_index(@days)}>
        <title>{day_text(day)}: {count(count, "report")}</title>
        <rect x={index * 10} y="0" width="10" height="50" class="fill-transparent" />
        <rect :if={count == 0} x={index * 10 + 1} y="49" width="8" height="1" class="fill-gray-300" />
        <rect
          :if={count > 0}
          x={index * 10 + 1}
          y={50 - 48 * count / @peak}
          width="8"
          height={48 * count / @peak}
          class="fill-red-700"
        />
      </g>
    </svg>
    <p id="reports-chart-ends" class="mt-1 flex justify-between text-sm text-gray-600">
      <span :for={day <- @ends}>{day}</span>
    </p>
    """
  end

  defp day_text(day), do: Calendar.strftime(day, "%-d %b %Y")
end
