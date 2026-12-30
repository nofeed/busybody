defmodule Busybody.Application do
  # See https://elixir.hexdocs.pm/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    :ok = Busybody.Secrets.load!()
    :ok = BusybodyWeb.ClientIp.check!()
    :ok = Busybody.CrashLog.install!()

    children = [
      BusybodyWeb.Telemetry,
      Busybody.Repo,
      pull_pool(),
      {Phoenix.PubSub, name: Busybody.PubSub},
      %{id: :recover_interrupted, start: {__MODULE__, :recover_interrupted, []}},
      {Oban, Application.fetch_env!(:busybody, Oban)},
      BusybodyWeb.Endpoint,
      BusybodyWeb.FirstAdmin
    ]

    # See https://elixir.hexdocs.pm/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Busybody.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # A child that is done before Oban starts, and leaves no process. In development, a second
  # `iex -S mix` beside the server must not take the server's jobs.
  def recover_interrupted do
    if Phoenix.Endpoint.server?(:busybody, BusybodyWeb.Endpoint),
      do: Busybody.Sources.recover_interrupted(DateTime.utc_now())

    :ignore
  end

  # A slow client keeps its connection for the whole download, so pulls have connections of their
  # own, and wait for one of these for up to a minute.
  defp pull_pool do
    options = [
      name: Busybody.PullPool,
      pool_size: 5,
      queue_target: 20_000,
      queue_interval: 20_000
    ]

    Supervisor.child_spec({Busybody.Repo, options}, id: Busybody.PullPool)
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    BusybodyWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
