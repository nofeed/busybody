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
    get-libraries.exec = ''
      set -e
      mix local.hex --force --if-missing
      mix local.rebar --force --if-missing
      mix deps.get --check-locked
    '';

    check-format.exec = "mix format --check-formatted";
    check-credo.exec = "MIX_ENV=test mix credo --strict";
    check-sobelow.exec = "MIX_ENV=test mix sobelow --strict --exit low --skip";
    check-dialyzer.exec = "MIX_ENV=test mix dialyzer";
    check-typescript.exec = "tsc --project assets";
    check-docs.exec = "mix docs --warnings-as-errors";
    check-workflows.exec = "zizmor --offline .github";

    # Not part of `devenv test`: a new advisory is news about a library, not about the code tested.
    check-advisories.exec = "mix hex.audit && MIX_ENV=test mix deps.audit";

    # The compiler's type checker reports violations as warnings.
    check-tests.exec = ''
      set -e
      MIX_ENV=test mix compile --warnings-as-errors
      MIX_ENV=test mix xref graph --format cycles --label compile-connected --fail-above 0
      status=0
      MIX_ENV=test mix test --cover --warnings-as-errors || status=$?
      # 2 means that tests failed. Coverage and warnings have other numbers.
      if [ $status = 2 ]; then
        if MIX_ENV=test mix test --failed; then
          echo "FLAKY: what failed passed the second time."
        else
          echo "BROKEN: it failed twice."
        fi
      fi
      exit $status
    '';

    # Every order and every random value is a new chance to find a test that fails now and then.
    check-flaky.exec = ''
      failed=0
      for run in $(seq "$1"); do
        report "Tests, run $run" env MIX_ENV=test mix test || failed=1
      done
      exit $failed
    '';

    # Runs a command, and says on the page of the CI run why it failed.
    report.exec = ''
      set -o pipefail
      name=$1
      shift
      log=$(mktemp)
      trap 'rm -f "$log"' EXIT
      "$@" 2>&1 | tee "$log" && exit 0
      echo "FAILED: $name"
      sed -i 's/\x1b\[[0-9;]*m//g' "$log"
      {
        echo "### $name failed"
        grep -E '^(FLAKY|BROKEN):' "$log"
        echo '~~~'
        { grep -E -A 12 '^ +[0-9]+\) (test|property) ' "$log" || tail -n 40 "$log"; } | head -n 200
        echo '~~~'
      } >>"''${GITHUB_STEP_SUMMARY:-/dev/null}"
      exit 1
    '';

    # Not part of `devenv test`, which needs no Docker. PostgreSQL must run (`devenv up`).
    check-medallion.exec = ''
      set -e
      compose="docker compose --file test/medallion/compose.yaml"
      trap '$compose down --rmi local' EXIT
      $compose up --build --detach --wait
      mkdir -p _build
      $compose cp tls:/data/caddy/pki/authorities/local/root.crt _build/medallion-ca.crt
      MIX_ENV=test mix test --only medallion --warnings-as-errors || {
        $compose logs
        exit 1
      }
    '';
  };

  # A profile, so that nobody downloads Chromium without asking for it:
  # `devenv --profile browser shell -- check-browser`. PostgreSQL must run (`devenv up`).
  profiles.browser.module = {
    packages = [ pkgs.nodejs ];
    env.PLAYWRIGHT_DIR = "${pkgs.playwright-test}/lib";
    env.PLAYWRIGHT_BROWSERS_PATH = "${pkgs.playwright-driver.browsers-chromium}";
    scripts.check-browser.exec = ''
      set -e
      export MIX_ENV=test PORT=4002
      get-libraries
      mix assets.setup
      mix assets.build
      mix test --only chromium --warnings-as-errors
    '';
  };

  # `devenv test` runs every check. CI runs the same command.
  enterTest = ''
    set -e
    wait_for_port 5432 60
    get-libraries
    failed=
    for check in format tests credo sobelow typescript dialyzer docs workflows; do
      report "$check" "check-$check" || failed="$failed $check"
    done
    [ -z "$failed" ] || { echo "Failed:$failed"; exit 1; }
  '';
}
