defmodule BusybodyWeb.DisconnectWorker do
  @moduledoc """
  Disconnects the open pages of sessions that a command on the server ended. The command runs apart
  from the server, and shares only the database with it.
  """

  use Oban.Worker, queue: :default

  alias Busybody.Accounts.UserToken
  alias BusybodyWeb.UserAuth

  @spec for_sessions([UserToken.t()]) :: Ecto.Changeset.t()
  def for_sessions(sessions), do: new(%{tokens: Enum.map(sessions, &Base.encode64(&1.token))})

  @impl true
  def perform(%Oban.Job{args: %{"tokens" => tokens}}),
    do: UserAuth.disconnect_sessions(Enum.map(tokens, &%{token: Base.decode64!(&1)}))
end
