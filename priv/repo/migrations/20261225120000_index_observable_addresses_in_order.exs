defmodule Busybody.Repo.Migrations.IndexObservableAddressesInOrder do
  use Ecto.Migration

  @disable_ddl_transaction true
  @disable_migration_lock true

  def change do
    create index(:observables, [:ip], concurrently: true)
  end
end
