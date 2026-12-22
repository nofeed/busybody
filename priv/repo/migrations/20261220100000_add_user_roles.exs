defmodule Busybody.Repo.Migrations.AddUserRoles do
  use Ecto.Migration

  def change do
    alter table(:users), do: add(:role, :text, null: false, default: "analyst")

    # An instance from before there were roles keeps somebody who can manage it. One row.
    # excellent_migrations:safety-assured-for-next-line raw_sql_executed
    execute "UPDATE users SET role = 'admin' WHERE id = (SELECT min(id) FROM users)", ""
  end
end
