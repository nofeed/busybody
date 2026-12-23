defmodule Busybody.Repo.Migrations.AddFeedVersionToSources do
  use Ecto.Migration

  # Goes up when a source moves to another feed, so a fetch of the old one stops.
  def change do
    alter table(:sources) do
      add :feed_version, :integer, null: false, default: 0
    end
  end
end
