defmodule Busybody.Audit do
  @moduledoc "The record of who changed what. The database refuses to change or delete an event."

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.Repo

  @doc """
  Records an action. Call it in the transaction of the change itself. Without a scope, the actor
  is someone who has not signed in, or a command that somebody ran on the server.
  """
  @spec log!(
          Scope.t() | :server | nil,
          action :: String.t(),
          subject :: String.t(),
          details :: map()
        ) ::
          Event.t()
  def log!(scope, action, subject, details \\ %{}) do
    {user_id, actor} =
      case scope do
        %Scope{user: user} -> {user.id, user.email}
        :server -> {nil, "server command"}
        nil -> {nil, "not signed in"}
      end

    Repo.insert!(%Event{
      user_id: user_id,
      actor: actor,
      action: action,
      subject: subject,
      details: details
    })
  end
end
