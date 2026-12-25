defmodule BusybodyWeb.BlocklistComponents do
  @moduledoc "How blocklists, their filters and their addresses are shown."

  use BusybodyWeb, :html

  import BusybodyWeb.IndicatorComponents

  alias Busybody.Blocklists.Blocklist
  alias Busybody.Extractor
  alias Busybody.Intel.Normalise

  @doc "The filter in one line, such as \"IPv4, CIDR · malicious · score 70+ · not expired\"."
  def filter_summary(%Blocklist{types: [], verdicts: []}), do: "Only the values you add"

  def filter_summary(%Blocklist{} = blocklist) do
    types = blocklist.types |> Enum.map(&type_label/1) |> Enum.uniq() |> Enum.join(", ")
    verdicts = Enum.map_join(blocklist.verdicts, ", ", &String.downcase(verdict_label(&1)))

    [
      types,
      verdicts,
      if(blocklist.min_score > 0, do: "score #{blocklist.min_score}+"),
      if(blocklist.labels != [], do: "label #{Enum.join(blocklist.labels, " or ")}"),
      "up to #{tlp_label(blocklist.max_tlp)}",
      "not expired"
    ]
    |> Enum.reject(&is_nil/1)
    |> Enum.join(" · ")
  end

  def feed_path(blocklist, format), do: ~p"/feeds/#{"#{blocklist.slug}.#{format}"}"

  def feed_url(blocklist, format, params \\ %{}),
    do: url(~p"/feeds/#{"#{blocklist.slug}.#{format}"}?#{params}")

  @doc "The name a client gives itself, without the version."
  def client_name(user_agent), do: user_agent |> String.split(["/", " "], parts: 2) |> hd()

  def refusal_text({:not_public, value}),
    do: "#{display_value(value)} is private or reserved. Blocking it could break your network."

  def refusal_text({:invalid, value}), do: "#{Defang.defang(value)} is not a valid value."

  def refusal_text({:false_positive, value}),
    do: "#{display_value(value)} is marked as a false positive, or contains one."

  def refusal_text({:too_large, value}) do
    min = Normalise.min_prefixes()

    "#{display_value(value)} is too large to block. The largest network you can add is a " <>
      "/#{min.ipv4} in IPv4 or a /#{min.ipv6} in IPv6."
  end

  def refusal_text({:allowlisted, value, name}),
    do:
      "#{display_value(value)} is never blocked, because of “#{name}” on the “Never block” list."

  def refusal_text({:host_bits, pasted, network}) do
    {:ok, _type, host, _tags} = Extractor.classify_host(pasted)
    [pasted, network, host] = Enum.map([pasted, network, host], &display_value/1)
    "#{pasted} is one host in #{network}. Enter #{host} or #{network}."
  end

  attr :pulls, :list, required: true
  attr :id, :string, required: true

  def last_pull(assigns) do
    ~H"""
    <%= case @pulls do %>
      <% [pull | _] -> %>
        <span title={pull.user_agent}>{client_name(pull.user_agent)}</span>
        <div class="text-sm text-gray-500">
          <.local_time id={@id} at={pull.pulled_at} format="ago" />
        </div>
      <% [] -> %>
        <span class="text-gray-500">Never</span>
    <% end %>
    """
  end

  attr :id, :string, required: true
  attr :text, :string, required: true
  slot :inner_block, required: true

  def copy_button(assigns) do
    ~H"""
    <.button id={@id} type="button" phx-hook="Copy" data-copy={@text} class="whitespace-nowrap">
      {render_slot(@inner_block)}
    </.button>
    """
  end
end
