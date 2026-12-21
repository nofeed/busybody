defmodule Busybody.Repo.Migrations.AddTags do
  use Ecto.Migration

  def change do
    alter table(:observables) do
      add :tags, {:array, :text}, null: false, default: []
    end

    alter table(:sources) do
      add :accepted_tags, {:array, :text}, null: false, default: []
    end
  end
end
