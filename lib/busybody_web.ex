defmodule BusybodyWeb do
  @moduledoc """
  The entrypoint for defining your web interface, such
  as controllers, components, channels, and so on.

  This can be used in your application as:

      use BusybodyWeb, :controller
      use BusybodyWeb, :html

  The definitions below will be executed for every controller,
  component, etc, so keep them short and clean, focused
  on imports, uses and aliases.

  Do NOT define functions inside the quoted expressions
  below. Instead, define additional modules and import
  those modules here.
  """

  def static_paths, do: ~w(assets fonts images favicon.ico robots.txt)

  @doc """
  An IP address as text in normal form, such as the `remote_ip` of a connection. An IPv4-mapped
  address is its IPv4 address.
  """
  @spec ip_text(:inet.ip_address()) :: String.t()
  def ip_text({_, _, _, _} = address), do: address |> :inet.ntoa() |> List.to_string()

  # Not `:inet.ntoa/1`, which writes the second word of a link-local address as a zone.
  def ip_text({_, _, _, _, _, _, _, _} = address) do
    words = address |> Tuple.to_list() |> Enum.map_join(":", &Integer.to_string(&1, 16))
    {:ok, _type, text, _tags} = Defang.normalise(:ipv6, words)
    text
  end

  def router do
    quote do
      use Phoenix.Router, helpers: false

      # Import common connection and controller functions to use in pipelines
      import Plug.Conn
      import Phoenix.Controller
      import Phoenix.LiveView.Router
    end
  end

  def channel do
    quote do
      use Phoenix.Channel
    end
  end

  def controller do
    quote do
      use Phoenix.Controller, formats: [:html, :json]

      use Gettext, backend: BusybodyWeb.Gettext

      import Plug.Conn

      unquote(verified_routes())
    end
  end

  def live_view do
    quote do
      use Phoenix.LiveView

      unquote(html_helpers())
    end
  end

  def live_component do
    quote do
      use Phoenix.LiveComponent

      unquote(html_helpers())
    end
  end

  def html do
    quote do
      use Phoenix.Component

      # Import convenience functions from controllers
      import Phoenix.Controller,
        only: [get_csrf_token: 0, view_module: 1, view_template: 1]

      # Include general helpers for rendering HTML
      unquote(html_helpers())
    end
  end

  defp html_helpers do
    quote do
      # Translation
      use Gettext, backend: BusybodyWeb.Gettext

      # HTML escaping functionality
      import Phoenix.HTML
      # Core UI components
      import BusybodyWeb.CoreComponents

      # Common modules used in templates
      alias BusybodyWeb.Layouts
      alias Phoenix.LiveView.JS

      # Routes generation with the ~p sigil
      unquote(verified_routes())
    end
  end

  def verified_routes do
    quote do
      use Phoenix.VerifiedRoutes,
        endpoint: BusybodyWeb.Endpoint,
        router: BusybodyWeb.Router,
        statics: BusybodyWeb.static_paths()
    end
  end

  @doc """
  When used, dispatch to the appropriate controller/live_view/etc.
  """
  defmacro __using__(which) when is_atom(which) do
    apply(__MODULE__, which, [])
  end
end
