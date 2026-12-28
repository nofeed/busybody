defmodule Busybody.Repo.Migrations.CreateIntelTables do
  use Ecto.Migration

  def change do
    create table(:sources) do
      add :name, :text, null: false
      add :connector, :text, null: false
      add :config, :map, null: false, default: %{}
      add :secrets, :binary
      add :interval_minutes, :integer, null: false
      add :enabled, :boolean, null: false, default: false
      add :confidence, :integer, null: false
      add :provider, :text
      add :tlp, :text, null: false
      add :ttl_days, :integer
      add :min_ipv4_prefix, :integer, null: false, default: 16
      add :accepted_tags, {:array, :text}, null: false, default: []
      add :whole_list, :boolean, null: false, default: false
      add :cursor, :map
      # Goes up when a source moves to another feed, so a fetch of the old one stops.
      add :feed_version, :integer, null: false, default: 0
      add :terms_accepted_at, :utc_datetime_usec
      add :withdrawn_at, :utc_datetime_usec
      add :next_fetch_at, :utc_datetime_usec
      add :failures, :integer, null: false, default: 0
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:sources, [:name])
    create constraint(:sources, :confidence_range, check: "confidence BETWEEN 0 AND 100")
    create constraint(:sources, :interval_minutes_positive, check: "interval_minutes > 0")

    # No source may send IPv4 networks larger than /12, not even Spamhaus DROP.
    create constraint(:sources, :min_ipv4_prefix_range,
             check: "min_ipv4_prefix BETWEEN 12 AND 32"
           )

    # The default sources that were installed once, so that a deleted one does not come back.
    create table(:installed_presets, primary_key: false) do
      add :key, :text, primary_key: true
    end

    create table(:observables) do
      add :type, :text, null: false
      add :value, :text, null: false
      add :ip, :inet
      add :tags, {:array, :text}, null: false, default: []
      add :stix_id, :text
      add :score, :integer, null: false, default: 0
      add :verdict, :text, null: false, default: "unknown"
      add :tlp, :text
      add :first_seen, :utc_datetime_usec
      add :last_seen, :utc_datetime_usec
      add :expires_at, :utc_datetime_usec
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:observables, [:type, :value])
    create index(:observables, [:ip])

    create index(:observables, ["ip inet_ops"],
             name: :observables_networks_index,
             using: :gist,
             where: "type IN ('ipv4_cidr', 'ipv6_cidr')"
           )

    # The limits, "Never block" and the excludes read the address, and people see the value.
    create constraint(:observables, :ip_is_value,
             check:
               "ip IS NOT DISTINCT FROM CASE WHEN type IN ('ipv4', 'ipv6', 'ipv4_cidr', 'ipv6_cidr') THEN value::inet END"
           )

    create table(:source_reports) do
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :confidence, :integer, null: false
      add :tlp, :text, null: false
      add :labels, {:array, :text}, null: false, default: []
      add :description, :text
      add :raw, :map, null: false
      add :partial, :boolean, null: false, default: false
      add :first_seen, :utc_datetime_usec, null: false
      add :last_seen, :utc_datetime_usec, null: false
      add :expires_at, :utc_datetime_usec, null: false
      add :left_at, :utc_datetime_usec
      timestamps(type: :utc_datetime_usec)
    end

    create constraint(:source_reports, :confidence_range, check: "confidence BETWEEN 0 AND 100")
    create unique_index(:source_reports, [:observable_id, :source_id])
    create index(:source_reports, [:source_id])

    create table(:report_days, primary_key: false) do
      add :observable_id, references(:observables, on_delete: :delete_all), primary_key: true
      add :source_id, references(:sources, on_delete: :delete_all), primary_key: true
      add :day, :date, primary_key: true
    end

    # Hash siblings of one sample: MD5, SHA-1, SHA-256 and SHA-512 of the same file. Each pair is
    # stored both ways, so the siblings of an observable are one lookup.
    create table(:observable_links, primary_key: false) do
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :linked_id, references(:observables, on_delete: :delete_all), null: false
    end

    create unique_index(:observable_links, [:observable_id, :linked_id])
    create index(:observable_links, [:linked_id])
  end
end
