defmodule BusybodyWeb.IndicatorComponents do
  @moduledoc "How types, verdicts, markings and reasons are shown."

  use Phoenix.Component

  import BusybodyWeb.CoreComponents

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

  @doc "The value to show. A malicious URL must not become a link when somebody copies the text."
  def display_value(%{type: :url, value: "http" <> rest}), do: "hxxp" <> rest
  def display_value(%{value: value}), do: value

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

  attr :verdict, :atom, required: true
  attr :score, :integer, required: true

  def verdict_badge(assigns) do
    ~H"""
    <.badge kind={@verdict}>{verdict_label(@verdict)} · {@score}</.badge>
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
