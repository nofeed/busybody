defmodule BusybodyWeb.UserLive.Login do
  use BusybodyWeb, :live_view

  alias Busybody.{Accounts, Mailer}

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <div class="mx-auto max-w-sm space-y-4">
        <div class="text-center">
          <.header>
            <p>Log in</p>
            <:subtitle>
              <%= if @current_scope do %>
                You need to reauthenticate to perform sensitive actions on your account.
              <% else %>
                No account? Ask an admin to invite you.
              <% end %>
            </:subtitle>
          </.header>
        </div>

        <div
          :if={@email? and local_mail_adapter?()}
          class="flex gap-3 rounded-lg bg-blue-50 p-4 text-blue-900"
        >
          <.icon name="hero-information-circle" class="size-6 shrink-0" />
          <div>
            <p>You are running the local mail adapter.</p>
            <p>
              To see sent emails, visit <.link href="/dev/mailbox" class="underline">the mailbox page</.link>.
            </p>
          </div>
        </div>

        <%!-- The forms ignore updates, or the page would erase what was typed before it connected. --%>
        <%= if @email? do %>
          <.form
            :let={f}
            for={@form}
            id="login_form_magic"
            action={~p"/users/log-in"}
            phx-submit="submit_magic"
            phx-update="ignore"
          >
            <.input
              readonly={!!@current_scope}
              field={f[:email]}
              type="email"
              label="Email"
              autocomplete="username"
              spellcheck="false"
              required
              phx-mounted={JS.focus()}
            />
            <.button variant="primary" class="w-full">
              Log in with email <span aria-hidden="true">→</span>
            </.button>
          </.form>

          <p class="text-center text-gray-500">or</p>
        <% else %>
          <p id="no-email" class="text-center text-gray-700">
            No password, or forgot it? Ask an admin for a sign-in link. If you are the only admin, see
            “Locked out” in the README.
          </p>
        <% end %>

        <.form
          :let={f}
          for={@form}
          id="login_form_password"
          action={~p"/users/log-in"}
          phx-update="ignore"
        >
          <.input
            readonly={!!@current_scope}
            field={f[:email]}
            type="email"
            label="Email"
            autocomplete="username"
            spellcheck="false"
            required
          />
          <.input
            field={@form[:password]}
            type="password"
            label="Password"
            autocomplete="current-password"
            spellcheck="false"
          />
          <.button variant="primary" class="w-full" name={@form[:remember_me].name} value="true">
            Log in and stay logged in <span aria-hidden="true">→</span>
          </.button>
          <.button class="w-full mt-2">
            Log in only this time
          </.button>
        </.form>
      </div>
    </Layouts.app>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    email =
      Phoenix.Flash.get(socket.assigns.flash, :email) ||
        get_in(socket.assigns, [:current_scope, Access.key(:user), Access.key(:email)])

    form = to_form(%{"email" => email}, as: "user")

    peer = get_connect_info(socket, :peer_data).address

    ip =
      BusybodyWeb.ip_text(BusybodyWeb.ClientIp.from(peer, get_connect_info(socket, :x_headers)))

    {:ok, assign(socket, form: form, ip: ip, email?: Mailer.configured?())}
  end

  @impl true
  def handle_event("submit_magic", %{"user" => %{"email" => email}}, socket) do
    true = socket.assigns.email?

    {kind, message} =
      case Accounts.request_sign_in_link(email, socket.assigns.ip, &url(~p"/users/log-in/#{&1}")) do
        :ok ->
          {:info,
           "If your email is in our system, you will receive instructions for logging in shortly."}

        {:error, {:retry_after, seconds}} ->
          {:error, BusybodyWeb.UserAuth.wait_message(seconds)}
      end

    {:noreply,
     socket
     |> put_flash(kind, message)
     |> push_navigate(to: ~p"/users/log-in")}
  end

  defp local_mail_adapter? do
    Application.get_env(:busybody, Busybody.Mailer)[:adapter] == Swoosh.Adapters.Local
  end
end
