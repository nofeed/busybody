# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :busybody, :scopes,
  user: [
    default: true,
    module: Busybody.Accounts.Scope,
    assign_key: :current_scope,
    access_path: [:user, :id],
    schema_key: :user_id,
    schema_type: :id,
    schema_table: :users,
    test_data_fixture: Busybody.AccountsFixtures,
    test_setup_helper: :register_and_log_in_user
  ]

config :busybody,
  ecto_repos: [Busybody.Repo],
  generators: [timestamp_type: :utc_datetime]

# The scheduler looks for due sources every minute; a failed fetch is retried by it, not by Oban.
config :busybody, Oban,
  repo: Busybody.Repo,
  queues: [fetch: 2, default: 2],
  # A job left running by a restart is discarded after an hour, so its source can be fetched
  # again. Busybody.Sources.FetchWorker stops a fetch well before that.
  lifeline: [rescue_after: {60, :minutes}],
  plugins: [
    {Oban.Plugins.Pruner, max_age: 86_400},
    {Oban.Plugins.Cron,
     crontab: [
       {"* * * * *", Busybody.Sources.Scheduler},
       {"20 3 * * *", Busybody.Intel.RescoreWorker},
       {"40 * * * *", Busybody.Attempts.PruneWorker},
       {"50 3 * * *", Busybody.Blocklists.PruneWorker}
     ]}
  ]

config :busybody, :search, Busybody.Search.Postgres
config :busybody, :pull_pool, Busybody.PullPool
# Proxies whose X-Forwarded-For is believed. See BusybodyWeb.ClientIp.
config :busybody, :trusted_proxies, []

# Configure the endpoint
config :busybody, BusybodyWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: BusybodyWeb.ErrorHTML, json: BusybodyWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Busybody.PubSub,
  live_view: [signing_salt: "nRI4WvIP"]

# Configure LiveView
config :phoenix_live_view,
  # the attribute set on all root tags. Used for Phoenix.LiveView.ColocatedCSS.
  root_tag_attribute: "phx-r"

# Configure the mailer
#
# By default it uses the "Local" adapter which stores the emails
# locally. You can see the emails in your browser, at "/dev/mailbox".
#
# For production it's recommended to configure a different adapter
# at the `config/runtime.exs`.
config :busybody, Busybody.Mailer, adapter: Swoosh.Adapters.Local

# Configure esbuild (the version is required)
config :esbuild,
  version: "0.25.4",
  busybody: [
    args:
      ~w(js/app.ts --bundle --target=es2022 --outdir=../priv/static/assets/js --external:/fonts/* --external:/images/* --alias:@=.),
    cd: Path.expand("../assets", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Configure tailwind (the version is required)
config :tailwind,
  version: "4.3.3",
  busybody: [
    args: ~w(
      --input=assets/css/app.css
      --output=priv/static/assets/css/app.css
    ),
    cd: Path.expand("..", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Configure Elixir's Logger
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

# Elixir's own JSON, for Phoenix and for jsonb columns.
config :phoenix, :json_library, JSON
config :postgrex, :json_library, JSON

# These give access, and pasted text can hold personal data, so they stay out of the logs.
config :phoenix, :filter_parameters, [
  "password",
  "token",
  "code",
  "secret",
  "auth_key",
  "paste",
  "text"
]

# Import environment specific config. This must remain at the bottom
# of this file so it overrides the configuration defined above.
# Migrations up to the first release create the schema; later ones change tables that hold data,
# and are checked. PostgreSQL 11 and later add a column with a constant default without
# rewriting the table, so only volatile defaults are checked.
config :excellent_migrations,
  start_after: "20261220070000",
  skip_checks: [:column_added_with_default]

import_config "#{config_env()}.exs"
