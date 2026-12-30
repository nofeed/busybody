defmodule BusybodyWeb.Router do
  use BusybodyWeb, :router

  import BusybodyWeb.UserAuth

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {BusybodyWeb.Layouts, :root}
    plug :protect_from_forgery

    plug :put_secure_browser_headers, %{
      "content-security-policy" =>
        "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
      # A page can show secrets, and stays readable in the browser's cache after signing out.
      "cache-control" => "no-store"
    }

    plug :fetch_current_scope_for_user
  end

  pipeline :feed do
    plug :put_secure_browser_headers, %{
      "content-security-policy" => "default-src 'none'; frame-ancestors 'none'",
      "referrer-policy" => "no-referrer"
    }
  end

  # Enable LiveDashboard and Swoosh mailbox preview in development
  if Application.compile_env(:busybody, :dev_routes) do
    # If you want to use the LiveDashboard in production, you should put
    # it behind authentication and allow only admins to access it.
    # If your application does not have an admins-only section yet,
    # you can use Plug.BasicAuth to set up some basic authentication
    # as long as you are also using SSL (which you should anyway).
    import Phoenix.LiveDashboard.Router

    scope "/dev" do
      pipe_through :browser

      live_dashboard "/dashboard", metrics: BusybodyWeb.Telemetry
      forward "/mailbox", Plug.Swoosh.MailboxPreview
    end
  end

  get "/healthz", BusybodyWeb.HealthController, :show

  # Firewalls authenticate with the token of the blocklist, without a session.
  scope "/feeds", BusybodyWeb do
    pipe_through :feed

    get "/:file", FeedController, :show
  end

  ## Authentication routes

  scope "/", BusybodyWeb do
    pipe_through [:browser, :require_authenticated_user, :require_two_step]

    live_session :require_authenticated_user,
      on_mount: [
        {BusybodyWeb.UserAuth, :require_authenticated},
        {BusybodyWeb.UserAuth, :require_two_step}
      ] do
      live "/", SearchLive
      live "/indicators/:id", IndicatorLive
      live "/blocklists", BlocklistLive.Index
      live "/allowlist", AllowlistLive
      live "/blocklists/new", BlocklistLive.Show, :new
      live "/blocklists/:id", BlocklistLive.Show, :show
      live "/blocklists/:id/edit", BlocklistLive.Show, :edit
      live "/users/settings", UserLive.Settings, :edit
      live "/users/settings/confirm-email/:token", UserLive.Settings, :confirm_email
    end

    live_session :require_admin,
      on_mount: [
        {BusybodyWeb.UserAuth, :require_admin},
        {BusybodyWeb.UserAuth, :require_two_step}
      ] do
      live "/users", UserLive.Index
      live "/sources", SourceLive.Index
      live "/sources/new/:kind", SourceLive.Form, :new
      live "/sources/:id", SourceLive.Show
      live "/sources/:id/edit", SourceLive.Form, :edit
    end

    post "/users/update-password", UserSessionController, :update_password
  end

  # Outside the scope above, which sends admins here until they have set it up.
  scope "/", BusybodyWeb do
    pipe_through [:browser, :require_authenticated_user]

    live_session :two_step_setup, on_mount: [{BusybodyWeb.UserAuth, :require_authenticated}] do
      live "/users/two-step/setup", UserLive.TwoStepSetup
    end
  end

  scope "/", BusybodyWeb do
    pipe_through [:browser]

    live_session :current_user,
      on_mount: [{BusybodyWeb.UserAuth, :mount_current_scope}] do
      live "/users/log-in", UserLive.Login, :new
      live "/users/log-in/:token", UserLive.Confirmation, :new
      live "/users/two-step", UserLive.TwoStep
    end

    post "/users/log-in", UserSessionController, :create
    post "/users/two-step", UserSessionController, :two_step
    delete "/users/log-out", UserSessionController, :delete
  end
end
