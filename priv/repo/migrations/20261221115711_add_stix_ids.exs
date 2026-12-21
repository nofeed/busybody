defmodule Busybody.Repo.Migrations.AddStixIds do
  use Ecto.Migration

  def change do
    alter table(:observables) do
      add :stix_id, :text
    end

    alter table(:fetch_runs) do
      add :without_stix_id, :integer, null: false, default: 0
    end
  end
end
