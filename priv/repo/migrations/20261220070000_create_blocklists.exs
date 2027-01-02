defmodule Busybody.Repo.Migrations.CreateBlocklists do
  use Ecto.Migration

  def change do
    # Not references: an event outlives the user it is about.
    create table(:audit_events) do
      add :user_id, :bigint
      add :actor, :text, null: false
      add :action, :text, null: false
      add :subject, :text, null: false
      add :details, :map, null: false, default: %{}
      add :inserted_at, :utc_datetime_usec, null: false
    end

    create index(:audit_events, [:inserted_at])

    execute """
            CREATE FUNCTION refuse_audit_change() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN RAISE EXCEPTION 'audit events cannot be changed'; END $$
            """,
            "DROP FUNCTION refuse_audit_change()"

    execute """
            CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION refuse_audit_change()
            """,
            "DROP TRIGGER audit_events_append_only ON audit_events"

    execute """
            CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
            FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change()
            """,
            "DROP TRIGGER audit_events_no_truncate ON audit_events"

    create table(:false_positives) do
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :user_id, references(:users, on_delete: :nilify_all)
      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create unique_index(:false_positives, [:observable_id])

    create table(:blocklists) do
      add :name, :text, null: false
      add :slug, :text, null: false
      add :types, {:array, :text}, null: false
      add :verdicts, {:array, :text}, null: false
      add :min_score, :integer, null: false
      add :min_providers, :integer, null: false
      add :labels, {:array, :text}, null: false, default: []
      add :max_tlp, :text, null: false
      add :token_hash, :binary, null: false
      add :version, :integer, null: false, default: 0
      add :values_changed_at, :utc_datetime_usec
      add :rows_changed_at, :utc_datetime_usec
      add :filling_until, :utc_datetime_usec
      add :max_growth, :integer, null: false
      add :max_shrinking, :integer, null: false
      add :max_added, :integer, null: false
      add :day_growth, :integer
      add :day_shrinking, :integer
      add :day_added, :integer
      add :waiting, {:array, :text}, null: false
      add :confirmed, :map
      add :held, :map
      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:blocklists, [:slug])
    create constraint(:blocklists, :min_score_range, check: "min_score BETWEEN 0 AND 100")

    create table(:blocklist_entries) do
      add :blocklist_id, references(:blocklists, on_delete: :delete_all), null: false
      add :kind, :text, null: false
      add :type, :text, null: false
      add :value, :text, null: false
      add :ip, :inet
      timestamps(type: :utc_datetime_usec)
    end

    create constraint(:blocklist_entries, :kind_known, check: "kind IN ('include', 'exclude')")

    create constraint(:blocklist_entries, :ip_is_value,
             check:
               "ip IS NOT DISTINCT FROM CASE WHEN type IN ('ipv4', 'ipv6', 'ipv4_cidr', 'ipv6_cidr') THEN value::inet END"
           )

    create unique_index(:blocklist_entries, [:blocklist_id, :type, :value])
    create index(:blocklist_entries, ["ip inet_ops"], using: :gist)

    create table(:blocklist_versions) do
      add :blocklist_id, references(:blocklists, on_delete: :delete_all), null: false
      add :number, :integer, null: false
      add :causes, {:array, :text}, null: false
      add :size, :integer, null: false
      add :added, :integer, null: false
      add :removed, :integer, null: false
      add :counted_added, :integer, null: false
      add :counted_removed, :float, null: false
      add :inserted_at, :utc_datetime_usec, null: false
    end

    create unique_index(:blocklist_versions, [:blocklist_id, :number])

    create table(:blocklist_rows, primary_key: false) do
      add :blocklist_id, references(:blocklists, on_delete: :delete_all),
        null: false,
        primary_key: true

      add :type, :text, null: false, primary_key: true
      add :value, :text, null: false, primary_key: true
      add :added, :integer, null: false, primary_key: true
      add :removed, :integer
      add :ip, :inet
      add :score, :integer
      add :last_seen, :utc_datetime_usec
      add :expires_at, :utc_datetime_usec
    end

    create index(:blocklist_rows, [:blocklist_id, :removed], where: "removed IS NOT NULL")

    # Empty but for the transaction that computes a list. The role that runs busybody may not create
    # temporary tables.
    create table(:blocklist_next, primary_key: false, modifiers: "UNLOGGED") do
      add :blocklist_id, :bigint, null: false
      add :type, :text, null: false
      add :value, :text, null: false
      add :added, :integer, null: false
      add :ip, :inet
      add :score, :integer
      add :last_seen, :utc_datetime_usec
      add :expires_at, :utc_datetime_usec
    end

    create table(:blocklist_pulls) do
      add :blocklist_id, references(:blocklists, on_delete: :delete_all), null: false
      add :user_agent, :text, null: false
      add :ip, :text, null: false, default: "unknown"
      add :pulled_at, :utc_datetime_usec, null: false
    end

    create unique_index(:blocklist_pulls, [:blocklist_id, :user_agent, :ip])

    create table(:allowlist_entries) do
      add :type, :text, null: false
      add :value, :text, null: false
      add :ip, :inet
      add :name, :text, null: false
      add :preset, :boolean, null: false
      timestamps(type: :utc_datetime_usec)
    end

    create constraint(:allowlist_entries, :ip_is_value,
             check:
               "ip IS NOT DISTINCT FROM CASE WHEN type IN ('ipv4', 'ipv6', 'ipv4_cidr', 'ipv6_cidr') THEN value::inet END"
           )

    create unique_index(:allowlist_entries, [:type, :value, :preset])
    create index(:allowlist_entries, ["ip inet_ops"], using: :gist)
  end
end
