defmodule Busybody.Blocklists.Pull do
  @moduledoc "The last time a client fetched a blocklist. There is one for each user agent and address."

  use Ecto.Schema

  alias Busybody.Blocklists.Blocklist

  schema "blocklist_pulls" do
    field :user_agent, :string
    field :ip, :string
    field :pulled_at, :utc_datetime_usec
    belongs_to :blocklist, Blocklist
  end
end
