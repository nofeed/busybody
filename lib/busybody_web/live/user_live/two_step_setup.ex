defmodule BusybodyWeb.UserLive.TwoStepSetup do
  @moduledoc "Sets up two-step sign-in: admins must, analysts may."

  use BusybodyWeb, :live_view

  on_mount {BusybodyWeb.UserAuth, :require_sudo_mode}

  import BusybodyWeb.BlocklistComponents, only: [copy_button: 1]

  alias Busybody.Accounts
  alias Busybody.Accounts.Scope

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <div class="mx-auto max-w-md space-y-6">
        <.header>
          Two-step sign-in
          <:subtitle :if={@backup_codes == nil}>
            After your password or a sign-in link, you will also enter a code from an
            authenticator app on your phone. {if Scope.admin?(@current_scope),
              do: "Admins must set it up."}
          </:subtitle>
        </.header>

        <%= cond do %>
          <% @backup_codes -> %>
            <section id="backup-codes" class="space-y-4">
              <p>
                It is on. Keep these backup codes somewhere safe, apart from your phone. Each works
                once, if you lose the app. They are not shown again.
              </p>
              <ul class="grid grid-cols-2 gap-2 rounded-lg bg-gray-50 p-4 font-mono">
                <li :for={code <- @backup_codes}>{code}</li>
              </ul>
              <.copy_button id="copy-backup-codes" text={Enum.join(@backup_codes, "\n")}>
                Copy codes
              </.copy_button>
              <.button navigate={~p"/"} variant="primary" class="w-full">I have saved them</.button>
            </section>
          <% @already_on -> %>
            <p id="already-on">
              It is on. If you lose your phone, use a backup code, or ask an admin to reset it.
            </p>
          <% @secret == nil -> %>
            <p id="preparing">Preparing your code…</p>
          <% true -> %>
            <ol class="list-decimal space-y-4 pl-5">
              <li>
                Scan this code with an authenticator app.
                <img
                  id="qr-code"
                  src={@qr_code}
                  alt="QR code for the authenticator app"
                  class="mt-3 size-48"
                />
                <p class="mt-2 text-sm text-gray-600">
                  Or enter this key by hand:
                  <code id="secret" class="break-all font-mono">{@secret_text}</code>
                </p>
              </li>
              <li>
                <.form for={@form} id="two_step_setup_form" phx-submit="enable">
                  <.input
                    field={@form[:code]}
                    type="text"
                    inputmode="numeric"
                    label="Then enter the 6 digits it shows"
                    autocomplete="one-time-code"
                    spellcheck="false"
                    required
                  />
                  <.button variant="primary" phx-disable-with="Checking…">Turn on</.button>
                </.form>
              </li>
            </ol>
        <% end %>
      </div>
    </Layouts.app>
    """
  end

  @impl true
  def mount(_params, _session, socket) do
    user = socket.assigns.current_scope.user
    on? = Accounts.two_step?(user)

    socket =
      assign(socket,
        page_title: "Two-step sign-in",
        backup_codes: nil,
        already_on: on?,
        secret: nil
      )

    # Each mount makes a new secret, and only the one that a code proves is stored. So none is shown
    # before the page connects, which mounts it again.
    if on? or not connected?(socket) do
      {:ok, socket}
    else
      {secret, uri} = Accounts.new_two_step(user)
      svg = uri |> EQRCode.encode() |> EQRCode.svg(viewbox: true)

      {:ok,
       assign(socket,
         secret: secret,
         secret_text:
           secret |> Base.encode32(padding: false) |> String.replace(~r/.{4}(?=.)/, "\\0 "),
         qr_code: "data:image/svg+xml;base64," <> Base.encode64(svg),
         form: empty_form(%{"code" => ""}, "setup")
       )}
    end
  end

  @impl true
  def handle_event("enable", %{"setup" => %{"code" => code}}, socket) do
    case Accounts.enable_two_step(socket.assigns.current_scope, socket.assigns.secret, code) do
      {:ok, codes} ->
        {:noreply, socket |> clear_flash() |> assign(backup_codes: codes)}

      {:error, :invalid_code} ->
        {:noreply,
         put_flash(
           socket,
           :error,
           "That code is not right. Check that the phone's clock is right."
         )}

      {:error, :already_on} ->
        {:noreply, assign(socket, already_on: true)}
    end
  end
end
