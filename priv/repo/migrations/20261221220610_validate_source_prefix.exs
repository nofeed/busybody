defmodule Busybody.Repo.Migrations.ValidateSourcePrefix do
  use Ecto.Migration

  # VALIDATE takes a SHARE UPDATE EXCLUSIVE lock: reads and writes go on while it checks the rows.
  def change do
    # excellent_migrations:safety-assured-for-next-line raw_sql_executed
    execute "ALTER TABLE sources VALIDATE CONSTRAINT min_ipv4_prefix_range", ""
  end
end
