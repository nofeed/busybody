defmodule Busybody.Repo.Migrations.CreateUsersAuthTables do
  use Ecto.Migration

  def change do
    execute "CREATE EXTENSION IF NOT EXISTS citext", ""

    create table(:users) do
      add :email, :citext, null: false
      add :hashed_password, :string
      add :confirmed_at, :utc_datetime
      add :role, :text, null: false, default: "analyst"
      add :two_step, :binary

      timestamps(type: :utc_datetime)
    end

    create unique_index(:users, [:email])

    create table(:users_tokens) do
      add :user_id, references(:users, on_delete: :delete_all), null: false
      add :token, :binary, null: false
      add :context, :string, null: false
      add :sent_to, :string
      add :authenticated_at, :utc_datetime

      timestamps(type: :utc_datetime, updated_at: false)
    end

    create index(:users_tokens, [:user_id])
    create unique_index(:users_tokens, [:context, :token])

    # Sign-in attempts, for the rate limits.
    create table(:attempts) do
      add :key, :text, null: false
      add :inserted_at, :naive_datetime_usec, null: false
    end

    create index(:attempts, [:key, :inserted_at])
    create index(:attempts, [:inserted_at])
  end
end
