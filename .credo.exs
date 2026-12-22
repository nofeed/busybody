%{
  configs: [
    %{
      name: "default",
      files: %{included: ["lib/", "test/", "priv/repo/migrations/"]},
      checks: %{
        extra: [
          {Credo.Check.Design.DuplicatedCode, []},
          {ExcellentMigrations.CredoCheck.MigrationsSafety, []}
        ]
      }
    }
  ]
}
