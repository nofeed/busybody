import Config

config :busybody, :secret_keys, "test #{Base.encode64(String.duplicate("t", 32))}"

# Only in tests, remove the complexity from the password hashing algorithm
config :bcrypt_elixir, :log_rounds, 1

# Configure your database
#
# The MIX_TEST_PARTITION environment variable can be used
# to provide built-in test partitioning in CI environment.
# Run `mix help test` for more information.
config :busybody, Busybody.Repo,
  username: "postgres",
  password: "postgres",
  hostname: "localhost",
  database: "busybody_test#{System.get_env("MIX_TEST_PARTITION")}",
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: System.schedulers_online() * 2

# Where Playwright is, which only the profile `browser` of devenv sets. Only a browser needs the server.
playwright = System.get_env("PLAYWRIGHT_DIR")

config :busybody, BusybodyWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "h0t+9HEB6Br+DPt3UZfeK4k2O+pLKgrvgUKQaXzC5eYzV/GSXvxssr350s7mUaqe",
  server: playwright != nil

config :busybody, Oban, testing: :manual

config :phoenix_test,
  endpoint: BusybodyWeb.Endpoint,
  otp_app: :busybody,
  playwright: [
    assets_dir: playwright,
    # Chromium itself, and not the smaller browser that Playwright takes when nobody watches.
    browser_pools: [
      [
        id: :default_pool,
        size: 1,
        browser_launch_opts: [channel: "chromium"],
        browser_launch_timeout: 30_000
      ]
    ],
    timeout: 10_000
  ]

config :busybody, :req_options, plug: {Req.Test, Busybody.Sources.HTTP}

# In test we don't send emails
config :busybody, Busybody.Mailer, adapter: Swoosh.Adapters.Test

# Disable swoosh api client as it is only required for production adapters
config :swoosh, :api_client, false

# Print only warnings and errors during test
config :logger, level: :warning

# Initialize plugs at runtime for faster test compilation
config :phoenix, :plug_init_mode, :runtime

# Enable helpful, but potentially expensive runtime checks
config :phoenix_live_view,
  enable_expensive_runtime_checks: true

# Sort query params output of verified routes for robust url comparisons
config :phoenix,
  sort_verified_routes_query_params: true
