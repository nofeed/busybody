defmodule Busybody.Audit do
  @moduledoc "The record of who changed what. The database refuses to change or delete an event."

  alias Busybody.Accounts.Scope
  alias Busybody.Audit.Event
  alias Busybody.Repo

  @doc "Records an action. Call it in the transaction of the change itself."
  @spec log!(Scope.t(), action :: String.t(), subject :: String.t(), details :: map()) ::
          Event.t()
  def log!(%Scope{user: user}, action, subject, details \\ %{}) do
    Repo.insert!(%Event{
      organization_id: user.organization_id,
      user_id: user.id,
      actor: user.email,
      action: action,
      subject: subject,
      details: details
    })
  end
end
