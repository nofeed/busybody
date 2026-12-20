defmodule Busybody.Application do
  # See https://elixir.hexdocs.pm/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    children = [
      BusybodyWeb.Telemetry,
      Busybody.Repo,
      {DNSCluster, query: Application.get_env(:busybody, :dns_cluster_query) || :ignore},
      {Phoenix.PubSub, name: Busybody.PubSub},
      # Start a worker by calling: Busybody.Worker.start_link(arg)
      # {Busybody.Worker, arg},
      # Start to serve requests, typically the last entry
      BusybodyWeb.Endpoint
    ]

    # See https://elixir.hexdocs.pm/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Busybody.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    BusybodyWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
