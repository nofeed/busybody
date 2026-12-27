defmodule Busybody.Intel.Observable do
  @moduledoc """
  A value that at least one source has reported, identified by `(type, value)`.

  Everything but the identity is computed from its source reports.
  """

  use Ecto.Schema

  alias Busybody.Intel.{Inet, Normalise, SourceReport, TLP}

  @type t :: %__MODULE__{}

  schema "observables" do
    field :type, Ecto.Enum, values: Normalise.types()
    field :value, :string
    field :ip, Inet
    # The deterministic identifier of its STIX cyber-observable, nil when stix refuses the value.
    field :stix_id, :string

    # Not empty only for a source that accepts such values, such as the demo. Blocklists skip them.
    field :tags, {:array, Ecto.Enum}, values: Normalise.tags(), default: []
    field :score, :integer, default: 0
    field :verdict, Ecto.Enum, values: [:malicious, :suspicious, :unknown], default: :unknown
    field :tlp, Ecto.Enum, values: TLP.levels()
    field :first_seen, :utc_datetime_usec
    field :last_seen, :utc_datetime_usec
    field :expires_at, :utc_datetime_usec

    # Set by `Busybody.Intel.assess/2`: marked itself, or a network that contains a marked value.
    field :false_positive, Ecto.Enum, values: [:marked, :contains], virtual: true

    has_many :source_reports, SourceReport
    timestamps(type: :utc_datetime_usec)
  end
end
