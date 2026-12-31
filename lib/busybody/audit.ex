defmodule Busybody.Audit do
  @moduledoc "The record of who changed what. The database refuses to change or delete an event."

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.{Repo, Storable}

  @max_reason 500

  @doc """
  Records an action. Call it in the transaction of the change itself. Without a scope, the actor
  is someone who has not signed in, a command that somebody ran on the server, or busybody itself.
  """
  @spec log!(
          Scope.t() | :server | :busybody | nil,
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
        :busybody -> {nil, "busybody"}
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

  @doc "The reason that a person gives for an action, trimmed: 1 to 500 characters."
  @spec reason(String.t()) :: {:ok, String.t()} | {:error, :no_reason}
  def reason(text) do
    text = String.trim(text)

    if String.length(text) in 1..@max_reason and Storable.check(text) == :ok,
      do: {:ok, text},
      else: {:error, :no_reason}
  end
end
