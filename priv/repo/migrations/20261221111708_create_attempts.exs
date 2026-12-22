defmodule Busybody.Repo.Migrations.CreateAttempts do
  use Ecto.Migration

  def change do
    create table(:attempts) do
      add :key, :text, null: false
      add :inserted_at, :naive_datetime_usec, null: false
    end

    # The table is new and empty.
    # excellent_migrations:safety-assured-for-next-line index_not_concurrently
    create index(:attempts, [:key, :inserted_at])
    # excellent_migrations:safety-assured-for-next-line index_not_concurrently
    create index(:attempts, [:inserted_at])
  end
end
