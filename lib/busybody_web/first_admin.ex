defmodule BusybodyWeb.FirstAdmin do
  @moduledoc """
  Lets the first admin in. Nobody can register, so when the server starts and no admin has signed
  in yet, it writes a sign-in link for `BUSYBODY_ADMIN_EMAIL` to the log.

  The link works once, for 15 minutes. Starting the server again makes a new one.
  """

  use BusybodyWeb, :verified_routes
  use Task

  alias Busybody.Accounts

  require Logger

  def start_link(_options) do
    if Phoenix.Endpoint.server?(:busybody, BusybodyWeb.Endpoint),
      do: Task.start_link(fn -> log_link(Application.get_env(:busybody, :admin_email)) end),
      else: :ignore
  end

  @spec log_link(email :: String.t() | nil) :: :ok
  def log_link(email) do
    cond do
      Accounts.admin_signed_in?() ->
        :ok

      email in [nil, ""] ->
        Logger.warning("Nobody can sign in yet. Set BUSYBODY_ADMIN_EMAIL and start again.")

      true ->
        token = Accounts.create_first_admin_token(email)

        Logger.warning(
          "Setup: sign in as #{email} within 15 minutes at #{url(~p"/users/log-in/#{token}")}"
        )
    end
  end
end
