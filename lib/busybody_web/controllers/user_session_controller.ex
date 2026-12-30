defmodule BusybodyWeb.UserSessionController do
  use BusybodyWeb, :controller

  alias Busybody.Accounts
  alias BusybodyWeb.UserAuth

  def create(conn, %{"_action" => "confirmed"} = params) do
    create(conn, params, "User confirmed successfully.")
  end

  def create(conn, params) do
    create(conn, params, "Welcome back!")
  end

  # magic link login
  defp create(conn, %{"user" => %{"token" => token} = user_params}, info) do
    case Accounts.sign_in_with_link(token, BusybodyWeb.ip_text(conn.remote_ip)) do
      {:ok, {user, tokens_to_disconnect}} ->
        UserAuth.disconnect_sessions(tokens_to_disconnect)

        conn
        |> put_flash(:info, info)
        |> UserAuth.log_in_user(user, user_params)

      {:code_needed, {user, tokens_to_disconnect}} ->
        UserAuth.disconnect_sessions(tokens_to_disconnect)
        UserAuth.ask_for_code(conn, user, "link", user_params, info)

      {:error, :invalid} ->
        conn
        |> put_flash(:error, "The link is invalid or it has expired.")
        |> redirect(to: ~p"/users/log-in")

      {:error, {:retry_after, seconds}} ->
        conn
        |> put_flash(:error, UserAuth.wait_message(seconds))
        |> redirect(to: ~p"/users/log-in")
    end
  end

  # email + password login
  defp create(conn, %{"user" => user_params}, info) do
    %{"email" => email, "password" => password} = user_params

    case Accounts.sign_in_with_password(email, password, BusybodyWeb.ip_text(conn.remote_ip)) do
      {:ok, user} ->
        conn
        |> put_flash(:info, info)
        |> UserAuth.log_in_user(user, user_params)

      {:code_needed, user} ->
        UserAuth.ask_for_code(conn, user, "password", user_params, info)

      # In order to prevent user enumeration attacks, don't disclose whether the email is registered.
      {:error, :invalid} ->
        conn
        |> put_flash(:error, "Invalid email or password")
        |> put_flash(:email, String.slice(email, 0, 160))
        |> redirect(to: ~p"/users/log-in")

      {:error, {:retry_after, seconds}} ->
        conn
        |> put_flash(:error, UserAuth.wait_message(seconds))
        |> put_flash(:email, String.slice(email, 0, 160))
        |> redirect(to: ~p"/users/log-in")
    end
  end

  def two_step(conn, %{"user" => %{"code" => code}}) do
    case UserAuth.pending_code(get_session(conn)) do
      {:ok, pending} ->
        check_code(conn, pending, code)

      :none ->
        conn
        |> delete_session(:two_step)
        |> put_flash(:error, "Log in again: the code must follow within 5 minutes.")
        |> redirect(to: ~p"/users/log-in")
    end
  end

  defp check_code(conn, %{"id" => id, "method" => method, "info" => info} = pending, code) do
    case Accounts.sign_in_with_code(id, code, method, BusybodyWeb.ip_text(conn.remote_ip)) do
      {:ok, user} ->
        conn
        |> put_flash(:info, info)
        |> UserAuth.log_in_user(user, %{"remember_me" => pending["remember_me"]})

      {:error, :invalid} ->
        conn |> put_flash(:error, "That code is not right.") |> redirect(to: ~p"/users/two-step")

      {:error, :already_used} ->
        conn
        |> put_flash(
          :error,
          "That code was already used. Wait until your app shows the next one."
        )
        |> redirect(to: ~p"/users/two-step")

      {:error, {:retry_after, seconds}} ->
        conn
        |> put_flash(:error, UserAuth.wait_message(seconds))
        |> redirect(to: ~p"/users/two-step")
    end
  end

  def update_password(conn, %{"user" => user_params}) do
    user = conn.assigns.current_scope.user
    true = Accounts.sudo_mode?(user)
    {:ok, {user, expired_tokens}} = Accounts.update_user_password(user, user_params)

    # disconnect all existing LiveViews with old sessions
    UserAuth.disconnect_sessions(expired_tokens)

    conn
    |> put_session(:user_return_to, ~p"/")
    |> put_flash(:info, "Password updated successfully!")
    |> UserAuth.log_in_user(user)
  end

  def delete(conn, _params) do
    conn
    |> put_flash(:info, "Logged out successfully.")
    |> UserAuth.log_out_user()
  end
end
