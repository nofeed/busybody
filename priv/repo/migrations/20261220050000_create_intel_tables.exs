defmodule Busybody.Repo.Migrations.CreateIntelTables do
  use Ecto.Migration

  # Written before busybody's first release: the tables it changes are new or still empty.
  # excellent_migrations:safety-assured-for-this-file raw_sql_executed
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently
  # excellent_migrations:safety-assured-for-this-file column_reference_added
  # excellent_migrations:safety-assured-for-this-file check_constraint_added

  def change do
    execute "CREATE EXTENSION IF NOT EXISTS pg_trgm", ""

    create table(:organizations) do
      add :name, :text, null: false
      timestamps(type: :utc_datetime_usec)
    end

    create table(:sources) do
      add :organization_id, references(:organizations, on_delete: :delete_all), null: false
      add :name, :text, null: false
      add :connector, :text, null: false
      add :config, :map, null: false, default: %{}
      add :interval_minutes, :integer, null: false
      add :enabled, :boolean, null: false, default: false
      add :confidence, :integer, null: false
      add :tlp, :text, null: false
      add :ttl_days, :integer
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:sources, [:organization_id, :name])
    create constraint(:sources, :confidence_range, check: "confidence BETWEEN 0 AND 100")

    create table(:observables) do
      add :type, :text, null: false
      add :value, :text, null: false
      add :ip, :inet
      add :score, :integer, null: false, default: 0
      add :verdict, :text, null: false, default: "unknown"
      add :tlp, :text
      add :first_seen, :utc_datetime_usec
      add :last_seen, :utc_datetime_usec
      add :expires_at, :utc_datetime_usec
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:observables, [:type, :value])
    create index(:observables, ["ip inet_ops"], using: :gist)
    create index(:observables, ["value gin_trgm_ops"], using: :gin)
    create index(:observables, [:expires_at])

    create table(:source_reports) do
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :confidence, :integer, null: false
      add :tlp, :text, null: false
      add :labels, {:array, :text}, null: false, default: []
      add :description, :text
      add :raw, :map, null: false
      add :first_seen, :utc_datetime_usec, null: false
      add :last_seen, :utc_datetime_usec, null: false
      add :expires_at, :utc_datetime_usec, null: false
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:source_reports, [:observable_id, :source_id])
    create index(:source_reports, [:source_id])

    create table(:report_days, primary_key: false) do
      add :observable_id, references(:observables, on_delete: :delete_all), primary_key: true
      add :source_id, references(:sources, on_delete: :delete_all), primary_key: true
      add :day, :date, primary_key: true
    end
  end
end
