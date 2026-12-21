defmodule Busybody.Repo.Migrations.CreateAttempts do
  use Ecto.Migration

  def change do
    create table(:attempts) do
      add :key, :text, null: false
      add :inserted_at, :naive_datetime_usec, null: false
    end

    create index(:attempts, [:key, :inserted_at])
    create index(:attempts, [:inserted_at])
  end
end
