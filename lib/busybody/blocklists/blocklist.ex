defmodule Busybody.Blocklists.Blocklist do
  @moduledoc "A saved filter over the observables, published at `/feeds/:slug.txt` and `.csv`."

  use Ecto.Schema

  import Ecto.Changeset

  alias Busybody.Accounts.Organization
  alias Busybody.Blocklists.{Entry, Pull}
  alias Busybody.Intel.{Indicator, TLP}

  @type t :: %__MODULE__{}

  @derive {Phoenix.Param, key: :id}
  schema "blocklists" do
    field :name, :string
    field :slug, :string

    field :types, {:array, Ecto.Enum},
      values: Indicator.types(),
      default: [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr]

    field :verdicts, {:array, Ecto.Enum},
      values: [:malicious, :suspicious, :unknown],
      default: [:malicious]

    field :min_score, :integer, default: 70
    field :labels, {:array, :string}, default: []
    field :max_tlp, Ecto.Enum, values: TLP.levels(), default: :green
    field :token_hash, :binary, redact: true

    belongs_to :organization, Organization
    has_many :entries, Entry
    has_many :pulls, Pull
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(blocklist, attrs) do
    blocklist
    |> cast(attrs, [:name, :slug, :types, :verdicts, :min_score, :labels, :max_tlp])
    |> update_change(:labels, fn labels -> labels |> Enum.map(&String.trim/1) |> Enum.uniq() end)
    |> validate_required([:name, :slug, :min_score, :max_tlp])
    |> validate_length(:name, max: 100)
    |> validate_format(:slug, ~r/\A[a-z0-9][a-z0-9-]{0,62}\z/,
      message: "use lower-case letters, digits and dashes"
    )
    |> validate_length(:types, min: 1, message: "choose at least one")
    |> validate_length(:verdicts, min: 1, message: "choose at least one")
    |> validate_number(:min_score, greater_than_or_equal_to: 0, less_than_or_equal_to: 100)
    |> unique_constraint(:slug)
  end
end
