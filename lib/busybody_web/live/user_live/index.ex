defmodule BusybodyWeb.UserLive.Index do
  @moduledoc """
  Where admins invite people, change their roles and remove them.

  A new sign-in link is shown once: it stays in the memory of this process.
  """

  use BusybodyWeb, :live_view

  import BusybodyWeb.BlocklistComponents, only: [copy_button: 1]

  alias Busybody.Accounts
  alias BusybodyWeb.UserAuth

  @impl true
  def render(assigns) do
    ~H"""
    <Layouts.app flash={@flash} current_scope={@current_scope}>
      <.header>
        Users
        <:subtitle>
          Analysts search, mark false positives, and make and edit blocklists. Admins also manage users
          and the “Never block” list, and can delete blocklists and replace their tokens.
        </:subtitle>
      </.header>

      <.form
        for={@form}
        id="invite-form"
        phx-submit="invite"
        class="mb-6 flex flex-wrap items-start gap-3"
      >
        <div class="grow">
          <.input
            field={@form[:email]}
            type="email"
            aria-label="Email"
            placeholder="name@company.com"
            autocomplete="off"
            required
          />
        </div>
        <.input
          field={@form[:role]}
          type="select"
          aria-label="Role"
          options={[{"Analyst", "analyst"}, {"Admin", "admin"}]}
        />
        <.button variant="primary" phx-disable-with="Inviting…">Invite</.button>
      </.form>

      <section
        :if={@link}
        id="new-link"
        class="mb-8 rounded-xl border border-blue-200 bg-blue-50 p-6"
      >
        <h2 class="text-lg font-semibold">Send this link to {@link.email}</h2>
        <p class="mt-1 text-gray-700">
          Whoever has it can sign in as {@link.email}, once, within 24 hours. It is not shown again.
        </p>
        <div class="mt-4 flex flex-wrap items-center gap-3">
          <code id="link-url" class="break-all rounded bg-white px-3 py-2 font-mono text-sm">{@link.url}</code>
          <.copy_button id={"copy-link-#{:erlang.phash2(@link.url)}"} text={@link.url}>
            Copy link
          </.copy_button>
        </div>
      </section>

      <.table id="users" rows={@users} row_id={&"user-#{&1.id}"}>
        <:col :let={user} label="Email">
          <span class="inline-block min-w-48 break-all">{user.email}</span>
        </:col>
        <:col :let={user} label="Role">{role_label(user.role)}</:col>
        <:col :let={user} label="Status">
          {if user.confirmed_at, do: "Active", else: "Has not signed in yet"}
        </:col>
        <:col :let={user} label="Two-step">{if Accounts.two_step?(user), do: "On", else: "Off"}</:col>
        <:col :let={user} label="">
          <span :if={user.id == @current_scope.user.id} class="text-gray-600">You</span>
          <div :if={user.id != @current_scope.user.id} class="flex flex-wrap gap-x-5 gap-y-2">
            <.action event="change_role" user={user} role={other_role(user.role)}>
              Make {String.downcase(role_label(other_role(user.role)))}
            </.action>
            <.action event="new_link" user={user}>New sign-in link</.action>
            <.action
              :if={Accounts.two_step?(user)}
              event="reset_two_step"
              user={user}
              data-confirm={"Turn off two-step sign-in for #{user.email}? Do this only when they lost their app and their backup codes. They are signed out."}
            >
              Reset two-step
            </.action>
            <.action
              event="remove"
              user={user}
              data-confirm={"Remove #{user.email}? They are signed out at once."}
            >
              Remove
            </.action>
          </div>
        </:col>
      </.table>
    </Layouts.app>
    """
  end

  attr :event, :string, required: true
  attr :user, :map, required: true
  attr :role, :atom, default: nil
  attr :rest, :global
  slot :inner_block, required: true

  defp action(assigns) do
    ~H"""
    <button
      type="button"
      phx-click={@event}
      phx-value-id={@user.id}
      phx-value-role={@role}
      phx-disable-with="Wait…"
      class="cursor-pointer text-blue-700 hover:underline"
      {@rest}
    >
      {render_slot(@inner_block)}
    </button>
    """
  end

  defp role_label(:admin), do: "Admin"
  defp role_label(:analyst), do: "Analyst"

  defp other_role(:admin), do: :analyst
  defp other_role(:analyst), do: :admin

  @impl true
  def mount(_params, _session, socket),
    do: {:ok, socket |> assign(page_title: "Users", link: nil) |> load()}

  defp load(socket) do
    assign(socket,
      users: Accounts.list_users(socket.assigns.current_scope),
      form: empty_form(%{"email" => "", "role" => "analyst"}, "user")
    )
  end

  @impl true
  def handle_event("invite", %{"user" => params}, socket) do
    case Accounts.invite_user(socket.assigns.current_scope, params) do
      {:ok, {user, token}} -> {:noreply, socket |> show_link(user, token) |> load()}
      {:error, changeset} -> {:noreply, assign(socket, form: to_form(changeset))}
    end
  end

  def handle_event("new_link", %{"id" => id}, socket) do
    case Accounts.create_sign_in_token(socket.assigns.current_scope, id) do
      {:ok, {user, token}} -> {:noreply, show_link(socket, user, token)}
      {:error, :not_allowed} -> {:noreply, refused(socket)}
    end
  end

  def handle_event("change_role", %{"id" => id, "role" => role}, socket)
      when role in ["admin", "analyst"] do
    socket.assigns.current_scope
    |> Accounts.update_role(id, String.to_existing_atom(role))
    |> changed(socket)
  end

  def handle_event("reset_two_step", %{"id" => id}, socket) do
    socket.assigns.current_scope |> Accounts.reset_two_step(id) |> changed(socket)
  end

  def handle_event("remove", %{"id" => id}, socket) do
    socket.assigns.current_scope |> Accounts.remove_user(id) |> changed(socket)
  end

  # Open pages connect again, and then have the new role or no user.
  defp changed({:ok, sessions}, socket) do
    UserAuth.disconnect_sessions(sessions)
    {:noreply, socket |> assign(link: nil) |> clear_flash() |> load()}
  end

  defp changed({:error, :not_allowed}, socket), do: {:noreply, refused(socket)}

  defp show_link(socket, user, token) do
    link = %{email: user.email, url: url(~p"/users/log-in/#{token}")}
    socket |> clear_flash() |> assign(link: link)
  end

  defp refused(socket) do
    socket
    |> put_flash(:error, "That did not work: somebody else has changed these users.")
    |> load()
  end
end
