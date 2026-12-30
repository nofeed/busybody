defmodule Busybody.AccountsFixtures do
  @moduledoc """
  This module defines test helpers for creating
  entities via the `Busybody.Accounts` context.
  """

  import Ecto.Query

  alias Busybody.Accounts
  alias Busybody.Accounts.Scope

  def unique_user_email, do: "user#{System.unique_integer()}@example.com"
  def valid_user_password, do: "hello world!"

  @doc "An admin, unless `attrs` has another role."
  def valid_user_attributes(attrs \\ %{}) do
    Enum.into(attrs, %{
      email: unique_user_email(),
      role: :admin
    })
  end

  def unconfirmed_user_fixture(attrs \\ %{}) do
    {:ok, user} =
      attrs
      |> valid_user_attributes()
      |> Accounts.register_user()

    user
  end

  def user_fixture(attrs \\ %{}) do
    user = unconfirmed_user_fixture(attrs)

    token =
      extract_user_token(fn url ->
        Accounts.deliver_login_instructions(user, url)
      end)

    {:ok, {user, _expired_tokens}} =
      Accounts.login_user_by_magic_link(token)

    if user.role == :admin, do: two_step_fixture(user), else: user
  end

  def valid_backup_code, do: "abcd-efgh"

  @doc """
  Turns on two-step sign-in, as admins must have it, without an audit event. `code/1` works at once,
  and `valid_backup_code/0` once.
  """
  def two_step_fixture(user) do
    two_step = %{
      "secret" => NimbleTOTP.secret(),
      "used_at" => 0,
      "backup" => [:crypto.hash(:sha256, "abcdefgh")]
    }

    user |> Ecto.Changeset.change(two_step: two_step) |> Busybody.Repo.update!()
  end

  @doc "The code that the user's authenticator app shows now."
  def code(user), do: NimbleTOTP.verification_code(user.two_step["secret"])

  @doc "The code before the present one, with at least a second left in which it works."
  def previous_code(secret) do
    if rem(System.os_time(:second), 30) == 29, do: Process.sleep(1000)
    NimbleTOTP.verification_code(secret, time: System.os_time(:second) - 30)
  end

  def user_scope_fixture do
    user = user_fixture()
    user_scope_fixture(user)
  end

  def user_scope_fixture(user) do
    Scope.for_user(user)
  end

  @doc "Gives the user `valid_user_password/0`, without an audit event."
  def set_password(user) do
    user
    |> Accounts.User.password_changeset(%{password: valid_user_password()})
    |> Busybody.Repo.update!()
  end

  def extract_user_token(fun) do
    {:ok, captured_email} = fun.(&"[TOKEN]#{&1}[TOKEN]")
    [_, token | _] = String.split(captured_email.text_body, "[TOKEN]")
    token
  end

  def override_token_authenticated_at(token, authenticated_at) when is_binary(token) do
    Busybody.Repo.update_all(
      from(t in Accounts.UserToken,
        where: t.token == ^token
      ),
      set: [authenticated_at: authenticated_at]
    )
  end

  def generate_user_magic_link_token(user) do
    {encoded_token, user_token} = Accounts.UserToken.build_email_token(user, "login")
    Busybody.Repo.insert!(user_token)
    {encoded_token, user_token.token}
  end

  def offset_user_token(token, amount_to_add, unit) do
    dt = DateTime.add(DateTime.utc_now(:second), amount_to_add, unit)

    Busybody.Repo.update_all(
      from(ut in Accounts.UserToken, where: ut.token == ^token),
      set: [inserted_at: dt, authenticated_at: dt]
    )
  end
end
