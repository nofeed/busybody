defmodule Busybody.Blocklists.Blocklist do
  @moduledoc """
  A saved filter over the observables, published at `/feeds/:slug.txt` and `.csv`. One without types
  and verdicts has no filter, and holds only the values that people add.
  """

  use Ecto.Schema

  import Ecto.Changeset

  alias Busybody.Blocklists.{Cause, Confirmed, Entry, Held, Pull}
  alias Busybody.Intel.{Normalise, TLP}
  alias Busybody.Storable

  @type t :: %__MODULE__{}

  @slug_format ~r/\A[a-z0-9][a-z0-9-]{0,62}\z/

  @derive {Phoenix.Param, key: :id}
  schema "blocklists" do
    field :name, :string
    field :slug, :string

    field :types, {:array, Ecto.Enum},
      values: Normalise.types(),
      default: [:ipv4, :ipv6, :ipv4_cidr, :ipv6_cidr]

    field :verdicts, {:array, Ecto.Enum},
      values: [:malicious, :suspicious, :unknown],
      default: [:malicious]

    field :min_score, :integer, default: 70
    field :min_providers, :integer, default: 1
    field :labels, {:array, :string}, default: []
    field :max_tlp, Ecto.Enum, values: TLP.levels(), default: :green
    field :token_hash, :binary, redact: true

    # Of the stored contents. Version 0 means that they were never computed.
    field :version, :integer, default: 0
    field :values_changed_at, :utc_datetime_usec
    field :rows_changed_at, :utc_datetime_usec

    # Until a day after it first held a value, or until it became empty again. Until then, its growth
    # has no limit in percent for the day, nor for the hour in which its first values came. Nil means
    # that it never held a value.
    field :filling_until, :utc_datetime_usec

    # More than this in an hour is held: percent of the size, and a number of values.
    field :max_growth, :integer, default: 50
    field :max_shrinking, :integer, default: 50
    field :max_added, :integer, default: 10_000

    # The same for a day. Nil follows the limit for an hour.
    field :day_growth, :integer
    field :day_shrinking, :integer
    field :day_added, :integer

    # For the next computation: what asks for it, and what a person confirmed.
    field :waiting, {:array, Ecto.Enum}, values: Cause.all(), default: []
    embeds_one :confirmed, Confirmed
    embeds_one :held, Held

    has_many :entries, Entry
    has_many :pulls, Pull
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(blocklist, attrs) do
    blocklist
    |> cast(attrs, [
      :name,
      :slug,
      :types,
      :verdicts,
      :min_score,
      :min_providers,
      :labels,
      :max_tlp
    ])
    |> update_change(:labels, fn labels -> labels |> Enum.map(&String.trim/1) |> Enum.uniq() end)
    |> validate_required([:name, :slug, :min_score, :min_providers, :max_tlp])
    |> validate_length(:name, max: 100)
    |> validate_format(:slug, @slug_format, message: "use lower-case letters, digits and dashes")
    |> validate_filter()
    |> validate_number(:min_score, greater_than_or_equal_to: 0, less_than_or_equal_to: 100)
    |> validate_number(:min_providers, greater_than: 0, less_than_or_equal_to: 10)
    |> Storable.validate([:name, :labels])
    |> unique_constraint(:slug)
  end

  @doc "Adds what only an admin may set: how large a change has to be to be held."
  def limits_changeset(blocklist, attrs) do
    limits = [:max_growth, :max_shrinking, :max_added]

    blocklist
    |> cast(attrs, [:day_growth, :day_shrinking, :day_added | limits])
    |> validate_required(limits)
    |> validate_number(:max_growth, greater_than: 0, less_than_or_equal_to: 1_000)
    |> validate_number(:max_shrinking, greater_than: 0, less_than_or_equal_to: 100)
    |> validate_number(:max_added, greater_than: 0, less_than_or_equal_to: 1_000_000)
    |> validate_number(:day_growth, greater_than: 0, less_than_or_equal_to: 2_000)
    |> validate_number(:day_shrinking, greater_than: 0, less_than_or_equal_to: 100)
    |> validate_number(:day_added, greater_than: 0, less_than_or_equal_to: 2_000_000)
  end

  @doc "The limits for a day. Those that no admin has set follow the limits for an hour."
  @spec day_limits(t()) :: %{growth: integer(), shrinking: integer(), added: integer()}
  def day_limits(%__MODULE__{} = blocklist) do
    %{
      growth: blocklist.day_growth || 2 * blocklist.max_growth,
      shrinking: blocklist.day_shrinking || blocklist.max_shrinking,
      added: blocklist.day_added || 2 * blocklist.max_added
    }
  end

  @doc "Whether a blocklist could have this slug."
  @spec slug?(String.t()) :: boolean()
  def slug?(text), do: text =~ @slug_format

  @doc "The address of a blocklist, made from its name."
  @spec slug(String.t()) :: String.t()
  def slug(name) do
    name
    |> String.normalize(:nfd)
    |> String.downcase()
    |> String.replace(~r/[^a-z0-9\s-]/u, "")
    |> String.replace(~r/[\s-]+/, "-")
    |> String.trim("-")
    |> String.slice(0, 63)
  end

  defp validate_filter(changeset) do
    case {get_field(changeset, :types), get_field(changeset, :verdicts)} do
      {[], [_ | _]} -> add_error(changeset, :types, "choose at least one")
      {[_ | _], []} -> add_error(changeset, :verdicts, "choose at least one")
      _both_or_neither -> changeset
    end
  end
end
