defmodule Busybody.Repo.Migrations.TaxiiSeam do
  use Ecto.Migration

  def change do
    alter table(:fetch_runs) do
      add :skipped, :integer, null: false, default: 0
      # How many records were rejected for each reason a connector or a decoder gave.
      add :rejections, :map, null: false, default: %{}
      # Skipped and rejected STIX objects, by their type: whether 1b needs more of stix.
      add :by_type, :map, null: false, default: %{}
    end

    # Objects a source sent that busybody cannot map yet, kept so that a later version can.
    create table(:source_objects) do
      # excellent_migrations:safety-assured-for-next-line column_reference_added
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :stix_id, :text, null: false
      add :type, :text, null: false
      add :reason, :text, null: false
      add :raw, :map, null: false

      timestamps(type: :utc_datetime_usec)
    end

    # The table is new and empty.
    # excellent_migrations:safety-assured-for-next-line index_not_concurrently
    create unique_index(:source_objects, [:source_id, :stix_id])
  end
end
