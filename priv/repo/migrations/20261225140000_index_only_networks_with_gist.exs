defmodule Busybody.Repo.Migrations.IndexOnlyNetworksWithGist do
  use Ecto.Migration

  @disable_ddl_transaction true
  @disable_migration_lock true

  def change do
    create index(:observables, ["ip inet_ops"],
             name: :observables_networks_index,
             using: :gist,
             where: "type IN ('ipv4_cidr', 'ipv6_cidr')",
             concurrently: true
           )

    drop index(:observables, ["ip inet_ops"], using: :gist, concurrently: true)
  end
end
