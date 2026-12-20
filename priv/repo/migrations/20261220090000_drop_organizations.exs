defmodule Busybody.Repo.Migrations.DropOrganizations do
  use Ecto.Migration

  # One instance serves one company. Dropping a column also drops its indexes.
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
