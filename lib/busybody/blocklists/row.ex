defmodule Busybody.Blocklists.Row do
  @moduledoc """
  A value on a blocklist, from the version `added` until the version `removed`, which no longer has
  it. The list as it is now has the rows without a `removed`.
  """

  use Ecto.Schema

  alias Busybody.Blocklists.Blocklist
  alias Busybody.Intel.{Inet, Normalise}

  @primary_key false
  schema "blocklist_rows" do
    belongs_to :blocklist, Blocklist, primary_key: true
    field :type, Ecto.Enum, values: Normalise.types(), primary_key: true
    field :value, :string, primary_key: true
    field :added, :integer, primary_key: true
    field :removed, :integer
    field :ip, Inet
    field :score, :integer
    field :last_seen, :utc_datetime_usec
    field :expires_at, :utc_datetime_usec
  end
end
