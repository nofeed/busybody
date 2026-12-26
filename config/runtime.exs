import Config

# config/runtime.exs is executed for all environments, including
# during releases. It is executed after compilation and before the
# system starts, so it is typically used to load production configuration
# and secrets from environment variables or elsewhere. Do not define
# any compile-time configuration in here, as it won't be applied.
# The block below contains prod specific runtime configuration.

# ## Using releases
#
# If you use `mix release`, you need to explicitly enable the server
# by passing the PHX_SERVER=true when you start it:
#
#     PHX_SERVER=true bin/busybody start
#
# Alternatively, you can use `mix phx.gen.release` to generate a `bin/server`
# script that automatically sets the env var above.
if System.get_env("PHX_SERVER") do
  config :busybody, BusybodyWeb.Endpoint, server: true
end

if admin_email = System.get_env("BUSYBODY_ADMIN_EMAIL") do
  config :busybody, :admin_email, admin_email
end

config :busybody, BusybodyWeb.Endpoint,
  http: [port: String.to_integer(System.get_env("PORT", "4000"))]

if config_env() == :dev do
  # Reload browser tabs when matching files change.
  config :busybody, BusybodyWeb.Endpoint,
    live_reload: [
      web_console_logger: true,
      patterns: [
        # Static assets, except user uploads
        ~r"priv/static/(?!uploads/).*\.(js|css|png|jpeg|jpg|gif|svg)$"E,
        # Gettext translations
        ~r"priv/gettext/.*\.po$"E,
        # Router, Controllers, LiveViews and LiveComponents
        ~r"lib/busybody_web/router\.ex$"E,
        ~r"lib/busybody_web/(controllers|live|components)/.*\.(ex|heex)$"E
      ]
    ]
end

# Used by the abuse.ch sources that have no key of their own.
config :busybody, :abusech_auth_key, System.get_env("ABUSECH_AUTH_KEY")

# Addresses or networks, separated by commas, such as the reverse proxy in front of busybody.
config :busybody,
       :trusted_proxies,
       "BUSYBODY_TRUSTED_PROXIES"
       |> System.get_env("")
       |> String.split(",", trim: true)
       |> Enum.map(&String.trim/1)

if config_env() == :prod do
  database_url =
    System.get_env("DATABASE_URL") ||
      raise """
      environment variable DATABASE_URL is missing.
      For example: ecto://USER:PASS@HOST/DATABASE
      """

  maybe_ipv6 = if System.get_env("ECTO_IPV6") in ~w(true 1), do: [:inet6], else: []

  config :busybody, Busybody.Repo,
    # ssl: true,
    url: database_url,
    pool_size: String.to_integer(System.get_env("POOL_SIZE") || "10"),
    # For machines with several cores, consider starting multiple pools of `pool_size`
    # pool_count: 4,
    socket_options: maybe_ipv6

  # The secret key base is used to sign/encrypt cookies and other secrets.
  # A default value is used in config/dev.exs and config/test.exs but you
  # want to use a different value for prod and you most likely don't want
  # to check this value into version control, so we use an environment
  # variable instead.
  secret_key_base =
    System.get_env("SECRET_KEY_BASE") ||
      raise """
      environment variable SECRET_KEY_BASE is missing.
      You can generate one by calling: mix phx.gen.secret
      """

  # config/prod.exs redirects every host but localhost to https.
  url =
    case URI.new(System.get_env("BUSYBODY_URL", "")) do
      {:ok, %URI{scheme: "https", host: host, path: path, port: port}}
      when host not in [nil, ""] and path in [nil, "/"] ->
        [scheme: "https", host: host, port: port]

      {:ok, %URI{scheme: "http", host: host, path: path, port: port}}
      when host in ["localhost", "127.0.0.1"] and path in [nil, "/"] ->
        [scheme: "http", host: host, port: port]

      _other ->
        raise """
        environment variable BUSYBODY_URL must be the address that people open busybody at.
        For example: https://busybody.example.com, or http://localhost:4000 to try it out.
        Plain http works for localhost only.
        """
    end

  config :busybody, :dns_cluster_query, System.get_env("DNS_CLUSTER_QUERY")

  # The keys of the secrets in the database, separate from SECRET_KEY_BASE so that replacing that
  # one after a break-in does not make them unreadable. See Busybody.Secrets.
  if keys = System.get_env("BUSYBODY_SECRET_KEYS"), do: config(:busybody, :secret_keys, keys)

  config :busybody,
         :secret_key_file,
         System.get_env("BUSYBODY_SECRET_KEY_FILE", "/data/keys/secret.keys")

  config :busybody, BusybodyWeb.Endpoint,
    url: url,
    http: [
      # Enable IPv6 and bind on all interfaces.
      # Set it to  {0, 0, 0, 0, 0, 0, 0, 1} for local network only access.
      # See the documentation on https://bandit.hexdocs.pm/Bandit.html#t:options/0
      # for details about using IPv6 vs IPv4 and loopback vs public addresses.
      ip: {0, 0, 0, 0, 0, 0, 0, 0}
    ],
    secret_key_base: secret_key_base

  # ## SSL Support
  #
  # To get SSL working, you will need to add the `https` key
  # to your endpoint configuration:
  #
  #     config :busybody, BusybodyWeb.Endpoint,
  #       https: [
  #         ...,
  #         port: 443,
  #         cipher_suite: :strong,
  #         keyfile: System.get_env("SOME_APP_SSL_KEY_PATH"),
  #         certfile: System.get_env("SOME_APP_SSL_CERT_PATH")
  #       ]
  #
  # The `cipher_suite` is set to `:strong` to support only the
  # latest and more secure SSL ciphers. This means old browsers
  # and clients may not be supported. You can set it to
  # `:compatible` for wider support.
  #
  # `:keyfile` and `:certfile` expect an absolute path to the key
  # and cert in disk or a relative path inside priv, for example
  # "priv/ssl/server.key". For all supported SSL configuration
  # options, see https://plug.hexdocs.pm/Plug.SSL.html#configure/1
  #
  # We also recommend setting `force_ssl` in your config/prod.exs,
  # ensuring no data is ever sent via http, always redirecting to https:
  #
  #     config :busybody, BusybodyWeb.Endpoint,
  #       force_ssl: [hsts: true]
  #
  # Check `Plug.SSL` for all available options in `force_ssl`.

  # ## Configuring the mailer
  #
  # In production you need to configure the mailer to use a different adapter.
  # Here is an example configuration for Mailgun:
  #
  #     config :busybody, Busybody.Mailer,
  #       adapter: Swoosh.Adapters.Mailgun,
  #       api_key: System.get_env("MAILGUN_API_KEY"),
  #       domain: System.get_env("MAILGUN_DOMAIN")
  #
  # Most non-SMTP adapters require an API client. Swoosh supports Req, Hackney,
  # and Finch out-of-the-box. This configuration is typically done at
  # compile-time in your config/prod.exs:
  #
  #     config :swoosh, :api_client, Swoosh.ApiClient.Req
  #
  # See https://swoosh.hexdocs.pm/Swoosh.html#module-installation for details.
end
