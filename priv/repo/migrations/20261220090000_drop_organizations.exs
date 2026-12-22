defmodule Busybody.Repo.Migrations.DropOrganizations do
  use Ecto.Migration

  # One instance serves one company. Dropping a column also drops its indexes. This ran before
  # busybody's first release, on tables with no data yet, so the indexes are built in place.
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently
  # excellent_migrations:safety-assured-for-this-file table_dropped
  # excellent_migrations:safety-assured-for-this-file column_removed
  def up do
    for table <- [:users, :sources, :blocklists, :false_positives, :audit_events] do
      alter table(table), do: remove(:organization_id)
    end

    create unique_index(:sources, [:name])
    create unique_index(:false_positives, [:observable_id])
    create index(:audit_events, [:inserted_at])
    drop table(:organizations)
  end
end
