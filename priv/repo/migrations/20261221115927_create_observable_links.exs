defmodule Busybody.Repo.Migrations.CreateObservableLinks do
  use Ecto.Migration

  # Hash siblings of one sample: MD5, SHA-1, SHA-256 and SHA-512 of the same file. Each pair is
  # stored both ways, so the siblings of an observable are one lookup. The table is new and
  # empty, so its foreign keys check no rows and its indexes build at once.
  # excellent_migrations:safety-assured-for-this-file column_reference_added
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently
  def change do
    create table(:observable_links, primary_key: false) do
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :linked_id, references(:observables, on_delete: :delete_all), null: false
    end

    create unique_index(:observable_links, [:observable_id, :linked_id])
    create index(:observable_links, [:linked_id])
  end
end
