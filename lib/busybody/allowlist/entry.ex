defmodule Busybody.Allowlist.Entry do
  @moduledoc "A value that never goes on a blocklist. `preset` marks the ones that ship with busybody."

  use Ecto.Schema

  alias Busybody.Intel.{Inet, Normalise}

  @type t :: %__MODULE__{}

  schema "allowlist_entries" do
    field :type, Ecto.Enum, values: Normalise.types()
    field :value, :string
    field :ip, Inet
    field :name, :string
    field :preset, :boolean
    timestamps(type: :utc_datetime_usec)
  end

  @doc "In a query, the domains that a domain is under: `b.com` and `com` for `a.b.com`."
  defmacro parents(domain) do
    quote do
      fragment(
        """
        ARRAY(SELECT array_to_string((string_to_array(?, '.'))[i:], '.')
              FROM generate_series(2, cardinality(string_to_array(?, '.'))) AS i)
        """,
        unquote(domain),
        unquote(domain)
      )
    end
  end
end
