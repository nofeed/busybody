defmodule Busybody.Blocklists.Version do
  @moduledoc "A change of the values on a blocklist: what caused it, and how many came and left."

  use Ecto.Schema

  alias Busybody.Blocklists.Blocklist

  @type cause ::
          :fetch
          | :rescoring
          | :withdrawal
          | :restoring
          | :edit
          | :never_block
          | :false_positive
          | :expiry

  schema "blocklist_versions" do
    field :number, :integer

    field :cause, Ecto.Enum,
      values: [
        :fetch,
        :rescoring,
        :withdrawal,
        :restoring,
        :edit,
        :never_block,
        :false_positive,
        :expiry
      ]

    field :size, :integer
    field :added, :integer
    field :removed, :integer
    belongs_to :blocklist, Blocklist
    timestamps(type: :utc_datetime_usec, updated_at: false)
  end
end
