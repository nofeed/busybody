defmodule Busybody.Repo.Migrations.CreateBlocklists do
  use Ecto.Migration

  # Written before busybody's first release: the tables it changes are new or still empty.
  # excellent_migrations:safety-assured-for-this-file raw_sql_executed
  # excellent_migrations:safety-assured-for-this-file index_not_concurrently
  # excellent_migrations:safety-assured-for-this-file column_reference_added
  # excellent_migrations:safety-assured-for-this-file check_constraint_added

  def change do
    alter table(:users) do
      add :organization_id, references(:organizations, on_delete: :restrict)
    end

    execute "UPDATE users SET organization_id = (SELECT min(id) FROM organizations)", ""
    execute "ALTER TABLE users ALTER COLUMN organization_id SET NOT NULL", ""

    # Not references: an event outlives the user it is about.
    create table(:audit_events) do
      add :organization_id, :bigint, null: false
      add :user_id, :bigint
      add :actor, :text, null: false
      add :action, :text, null: false
      add :subject, :text, null: false
      add :details, :map, null: false, default: %{}
      add :inserted_at, :utc_datetime_usec, null: false
    end

    create index(:audit_events, [:organization_id, :inserted_at])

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

    create table(:false_positives) do
      add :organization_id, references(:organizations, on_delete: :delete_all), null: false
      add :observable_id, references(:observables, on_delete: :delete_all), null: false
      add :user_id, references(:users, on_delete: :nilify_all)
      timestamps(type: :utc_datetime_usec, updated_at: false)
    end

    create unique_index(:false_positives, [:organization_id, :observable_id])

    create table(:blocklists) do
      add :organization_id, references(:organizations, on_delete: :delete_all), null: false
      add :name, :text, null: false
      add :slug, :text, null: false
      add :types, {:array, :text}, null: false
      add :verdicts, {:array, :text}, null: false
      add :min_score, :integer, null: false
      add :labels, {:array, :text}, null: false, default: []
      add :max_tlp, :text, null: false
      add :token_hash, :binary, null: false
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

    create unique_index(:blocklist_entries, [:blocklist_id, :type, :value])

    create table(:blocklist_pulls) do
      add :blocklist_id, references(:blocklists, on_delete: :delete_all), null: false
      add :user_agent, :text, null: false
      add :pulled_at, :utc_datetime_usec, null: false
    end

    create unique_index(:blocklist_pulls, [:blocklist_id, :user_agent])
  end
end
