defmodule Busybody.Repo.Migrations.KeepMappedSourceObjects do
  use Ecto.Migration

  def change do
    alter table(:source_objects) do
      # The type stays the same, so PostgreSQL rewrites nothing.
      # excellent_migrations:safety-assured-for-next-line column_type_changed
      modify :reason, :text, null: true, from: {:text, null: false}
    end
  end
end
