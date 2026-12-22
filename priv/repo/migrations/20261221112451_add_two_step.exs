defmodule Busybody.Repo.Migrations.AddTwoStep do
  use Ecto.Migration

  def change do
    alter table(:users) do
      add :two_step, :binary
    end
  end
end
