defmodule Busybody.Repo.Migrations.GuardBlocklists do
  use Ecto.Migration

  # Written before busybody's first release: the tables it changes are new or still empty.
  # excellent_migrations:safety-assured-for-this-file raw_sql_executed
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently

  def change do
    alter table(:sources) do
      add :provider, :text
      add :min_ipv4_prefix, :integer, null: false, default: 16
    end

    execute "UPDATE sources SET provider = 'Spamhaus', min_ipv4_prefix = 12 WHERE name = 'Spamhaus DROP'",
            ""

    execute """
            UPDATE sources SET provider = 'abuse.ch'
            WHERE name IN ('Feodo Tracker', 'ThreatFox', 'URLhaus', 'MalwareBazaar')
            """,
            ""

    create table(:allowlist_entries) do
      add :type, :text, null: false
      add :value, :text, null: false
      add :ip, :inet
      add :name, :text, null: false
      add :preset, :boolean, null: false
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:allowlist_entries, [:type, :value, :preset])
    create index(:allowlist_entries, ["ip inet_ops"], using: :gist)
    create index(:blocklist_entries, ["ip inet_ops"], using: :gist)

    alter table(:blocklist_pulls) do
      add :ip, :text, null: false, default: "unknown"
    end

    drop unique_index(:blocklist_pulls, [:blocklist_id, :user_agent])
    create unique_index(:blocklist_pulls, [:blocklist_id, :user_agent, :ip])
  end
end
