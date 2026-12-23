{ pkgs, ... }:

{
  languages.elixir = {
    enable = true;
    package = pkgs.beam.packages.erlang_29.elixir_1_20;
    lsp.enable = false;
  };

  # `tsc` checks the scripts, which esbuild builds without Node. zizmor checks the CI workflows.
  packages = [
    pkgs.typescript
    pkgs.zizmor
  ];

  # The role and password are the ones in config/dev.exs and config/test.exs.
  services.postgres = {
    enable = true;
    listen_addresses = "127.0.0.1";
    initialScript = "CREATE ROLE postgres WITH LOGIN SUPERUSER PASSWORD 'postgres';";
  };

  scripts = {
    check-format.exec = "mix format --check-formatted";
    check-credo.exec = "MIX_ENV=test mix credo --strict";
    check-sobelow.exec = "MIX_ENV=test mix sobelow --strict --exit low --skip";
    check-dialyzer.exec = "MIX_ENV=test mix dialyzer";
    check-typescript.exec = "tsc --project assets";
    check-docs.exec = "mix docs --warnings-as-errors";
    check-workflows.exec = "zizmor --offline .github";

    # The compiler's type checker reports violations as warnings.
    check-tests.exec = ''
      set -e
      MIX_ENV=test mix compile --warnings-as-errors
      MIX_ENV=test mix xref graph --format cycles --label compile-connected --fail-above 0
      MIX_ENV=test mix test --cover --warnings-as-errors
    '';
  };

  # `devenv test` runs every check. CI runs the same command.
  enterTest = ''
    set -e
    wait_for_port 5432 60
    mix local.hex --force --if-missing
    mix local.rebar --force --if-missing
    mix deps.get --check-locked
    mix hex.audit
    MIX_ENV=test mix deps.audit
    check-format
    check-tests
    check-credo
    check-sobelow
    check-typescript
    check-dialyzer
    check-docs
    check-workflows
  '';
}
