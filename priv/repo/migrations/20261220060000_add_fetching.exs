defmodule Busybody.Repo.Migrations.AddFetching do
  use Ecto.Migration

  # Written before busybody's first release: the tables it changes are new or still empty.
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently
  # excellent_migrations:safety-assured-for-this-file column_reference_added
  # excellent_migrations:safety-assured-for-this-file table_dropped
  # excellent_migrations:safety-assured-for-this-file column_removed

  def up do
    Oban.Migration.up()

    alter table(:sources) do
      add :secrets, :binary
      add :cursor, :map
      add :terms_accepted_at, :utc_datetime_usec
      add :next_fetch_at, :utc_datetime_usec
      add :failures, :integer, null: false, default: 0
    end

    create table(:fetch_runs) do
      add :source_id, references(:sources, on_delete: :delete_all), null: false
      add :status, :text, null: false
      add :started_at, :utc_datetime_usec, null: false
      add :finished_at, :utc_datetime_usec
      add :new, :integer, null: false, default: 0
      add :updated, :integer, null: false, default: 0
      add :unchanged, :integer, null: false, default: 0
      add :rejected, :integer, null: false, default: 0
      add :error, :map
      add :retry_at, :utc_datetime_usec
    end

    create index(:fetch_runs, [:source_id, :started_at])
  end

  def down do
    drop table(:fetch_runs)

    alter table(:sources) do
      remove :secrets
      remove :cursor
      remove :terms_accepted_at
      remove :next_fetch_at
      remove :failures
    end

    Oban.Migration.down(version: 1)
  end
end
