defmodule Busybody.Repo.Migrations.CreateFetching do
  use Ecto.Migration

  def up do
    Oban.Migration.up(version: 14)

    create table(:fetch_runs) do
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :status, :text, null: false
      add :started_at, :utc_datetime_usec, null: false
      add :finished_at, :utc_datetime_usec
      add :new, :integer, null: false, default: 0
      add :updated, :integer, null: false, default: 0
      add :unchanged, :integer, null: false, default: 0
      add :rejected, :integer, null: false, default: 0
      add :without_stix_id, :integer, null: false, default: 0
      add :skipped, :integer, null: false, default: 0
      add :left, :integer
      add :shrunk_from, :integer
      add :shrunk_to, :integer
      # How many records were rejected for each reason a connector or a decoder gave.
      add :rejections, :map, null: false, default: %{}
      # Skipped and rejected STIX objects, by their type: whether 1b needs more of stix.
      add :by_type, :map, null: false, default: %{}
      add :error, :map
      add :retry_at, :utc_datetime_usec
    end

    create index(:fetch_runs, [:source_id, :started_at])

    # The STIX objects a source sent. The reason is why busybody cannot map one yet.
    create table(:source_objects) do
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :stix_id, :text, null: false
      add :type, :text, null: false
      add :reason, :text
      add :raw, :map, null: false
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:source_objects, [:source_id, :stix_id])
  end

  def down do
    drop table(:source_objects)
    drop table(:fetch_runs)
    Oban.Migration.down(version: 1)
  end
end
