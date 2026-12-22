defmodule Busybody.Repo.Migrations.GuardSourcePrefix do
  use Ecto.Migration

  # No source may send IPv4 networks larger than /12, not even Spamhaus DROP. The rows already
  # there are checked by the next migration, without blocking writes.
  def change do
    create constraint(:sources, :min_ipv4_prefix_range,
             check: "min_ipv4_prefix BETWEEN 12 AND 32",
             validate: false
           )
  end
end
