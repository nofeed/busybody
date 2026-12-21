defmodule BusybodyWeb.UserLive.TwoStep do
  @moduledoc "Asks for the code after a right password or link. The form posts to the session controller."

  use BusybodyWeb, :live_view

  alias BusybodyWeb.UserAuth

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <div class="mx-auto max-w-sm space-y-4">
        <div class="text-center">
          <.header>
            Enter your code
            <:subtitle>
              The 6 digits in your authenticator app, or one of your backup codes.
            </:subtitle>
          </.header>
        </div>

        <.form for={@form} id="two_step_form" action={~p"/users/two-step"} method="post">
          <.input
            field={@form[:code]}
            type="text"
            label="Code"
            autocomplete="one-time-code"
            spellcheck="false"
            required
            phx-mounted={JS.focus()}
          />
          <.button variant="primary" class="w-full">Log in</.button>
        </.form>
      </div>
    </Layouts.app>
    """
  end

  @impl true
  def mount(_params, session, socket) do
    case UserAuth.pending_code(session) do
      {:ok, _pending} ->
        {:ok, assign(socket, page_title: "Enter your code", form: to_form(%{}, as: "user"))}

      :none ->
        {:ok,
         socket
         |> put_flash(:error, "Log in again: the code must follow within 5 minutes.")
         |> redirect(to: ~p"/users/log-in")}
    end
  end
end
