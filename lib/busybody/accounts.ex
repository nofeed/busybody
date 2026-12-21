defmodule Busybody.Accounts do
  @moduledoc """
  The Accounts context.
  """

  import Ecto.Query, warn: false
  alias Busybody.Repo

  alias Busybody.Accounts.{Scope, User, UserNotifier, UserToken}
  alias Busybody.{Attempts, Audit}

  ## Database getters

  @doc """
  Gets a user by email.

  ## Examples

      iex> get_user_by_email("foo@example.com")
      %User{}

      iex> get_user_by_email("unknown@example.com")
      nil

  """
  def get_user_by_email(email) when is_binary(email) do
    Repo.get_by(User, email: email)
  end

  @doc """
  Gets a user by email and password.

  ## Examples

      iex> get_user_by_email_and_password("foo@example.com", "correct_password")
      %User{}

      iex> get_user_by_email_and_password("foo@example.com", "invalid_password")
      nil

  """
  def get_user_by_email_and_password(email, password)
      when is_binary(email) and is_binary(password) do
    user = Repo.get_by(User, email: email)
    if User.valid_password?(user, password), do: user
  end

  @doc """
  Gets a single user.

  Raises `Ecto.NoResultsError` if the User does not exist.

  ## Examples

      iex> get_user!(123)
      %User{}

      iex> get_user!(456)
      ** (Ecto.NoResultsError)

  """
  def get_user!(id), do: Repo.get!(User, id)

  ## Managing users

  @doc "Adds a user. Nobody can register: this is for `invite_user/2` and the first admin."
  def register_user(attrs) do
    %User{}
    |> User.invite_changeset(attrs)
    |> Repo.insert()
  end

  @spec admin_signed_in?() :: boolean()
  def admin_signed_in?,
    do: Repo.exists?(from u in User, where: u.role == :admin and not is_nil(u.confirmed_at))

  @doc "Adds the first admin when there is none with this address, and returns a sign-in token."
  @spec create_first_admin_token(email :: String.t()) :: token :: String.t()
  def create_first_admin_token(email) do
    {:ok, token} =
      Repo.transact(fn ->
        with nil <- get_user_by_email(email),
             {:ok, user} <- register_user(%{email: email, role: :admin}) do
          Audit.log!(Scope.for_user(user), "user.first_admin", email)
        end

        {:ok, email |> get_user_by_email() |> insert_email_token("login")}
      end)

    token
  end

  @spec list_users(Scope.t()) :: [User.t()]
  def list_users(%Scope{user: %User{role: :admin}}),
    do: Repo.all(from u in User, order_by: u.email)

  @doc "Adds a user, and returns a token to sign in with."
  @spec invite_user(Scope.t(), map()) ::
          {:ok, {User.t(), token :: String.t()}} | {:error, Ecto.Changeset.t()}
  def invite_user(%Scope{user: %User{role: :admin}} = scope, attrs) do
    Repo.transact(fn ->
      with {:ok, user} <- register_user(attrs) do
        Audit.log!(scope, "user.invite", user.email, %{role: user.role})
        {:ok, {user, insert_email_token(user, "invite")}}
      end
    end)
  end

  @doc "Replaces the token of an invitation, or lets in a user who forgot their password."
  @spec create_sign_in_token(Scope.t(), id :: String.t()) ::
          {:ok, {User.t(), token :: String.t()}} | {:error, :not_allowed}
  def create_sign_in_token(%Scope{} = scope, id) do
    change_other_user(scope, id, "user.sign_in_link", %{}, fn user ->
      Repo.delete_all(from UserToken, where: [user_id: ^user.id, context: "invite"])
      {user, insert_email_token(user, "invite")}
    end)
  end

  @doc "Returns the sessions of the user, to disconnect."
  @spec update_role(Scope.t(), id :: String.t(), :admin | :analyst) ::
          {:ok, [UserToken.t()]} | {:error, :not_allowed}
  def update_role(%Scope{} = scope, id, role) do
    change_other_user(scope, id, "user.change_role", %{role: role}, fn user ->
      user |> Ecto.Changeset.change(role: role) |> Repo.update!()
      sessions(user)
    end)
  end

  @doc "Returns the sessions the user had, to disconnect."
  @spec remove_user(Scope.t(), id :: String.t()) ::
          {:ok, [UserToken.t()]} | {:error, :not_allowed}
  def remove_user(%Scope{} = scope, id) do
    change_other_user(scope, id, "user.remove", %{}, fn user ->
      sessions = sessions(user)
      Repo.delete!(user)
      sessions
    end)
  end

  # Nobody changes themselves, so the admin who acts is always left. The lock keeps two admins from
  # removing each other at the same time.
  defp change_other_user(
         %Scope{user: %User{role: :admin, id: own_id}} = scope,
         id,
         action,
         details,
         change
       ) do
    Repo.transact(fn ->
      admins =
        from u in User, where: u.role == :admin, order_by: u.id, lock: "FOR UPDATE", select: u.id

      with true <- own_id in Repo.all(admins),
           %User{id: other_id} = user when other_id != own_id <- Repo.get(User, id) do
        result = change.(user)
        Audit.log!(scope, action, user.email, details)
        {:ok, result}
      else
        _ -> {:error, :not_allowed}
      end
    end)
  end

  defp sessions(user), do: Repo.all_by(UserToken, user_id: user.id, context: "session")

  ## Settings

  @doc """
  Checks whether the user is in sudo mode.

  The user is in sudo mode when the last authentication was done no further
  than 20 minutes ago. The limit can be given as second argument in minutes.
  """
  def sudo_mode?(user, minutes \\ -20)

  def sudo_mode?(%User{authenticated_at: ts}, minutes) when is_struct(ts, DateTime) do
    DateTime.after?(ts, DateTime.utc_now() |> DateTime.add(minutes, :minute))
  end

  def sudo_mode?(_user, _minutes), do: false

  @doc """
  Returns an `%Ecto.Changeset{}` for changing the user email.

  See `Busybody.Accounts.User.email_changeset/3` for a list of supported options.

  ## Examples

      iex> change_user_email(user)
      %Ecto.Changeset{data: %User{}}

  """
  def change_user_email(user, attrs \\ %{}, opts \\ []) do
    User.email_changeset(user, attrs, opts)
  end

  @doc """
  Updates the user email using the given token.

  If the token matches, the user email is updated and the token is deleted.
  """
  def update_user_email(user, token) do
    context = "change:#{user.email}"

    Repo.transact(fn ->
      with {:ok, query} <- UserToken.verify_change_email_token_query(token, context),
           %UserToken{sent_to: email} <- Repo.one(query),
           {:ok, user} <- Repo.update(User.email_changeset(user, %{email: email})),
           {_count, _result} <-
             Repo.delete_all(from(UserToken, where: [user_id: ^user.id, context: ^context])) do
        {:ok, user}
      else
        _ -> {:error, :transaction_aborted}
      end
    end)
  end

  @doc """
  Returns an `%Ecto.Changeset{}` for changing the user password.

  See `Busybody.Accounts.User.password_changeset/3` for a list of supported options.

  ## Examples

      iex> change_user_password(user)
      %Ecto.Changeset{data: %User{}}

  """
  def change_user_password(user, attrs \\ %{}, opts \\ []) do
    User.password_changeset(user, attrs, opts)
  end

  @doc """
  Updates the user password.

  Returns a tuple with the updated user, as well as a list of expired tokens.

  ## Examples

      iex> update_user_password(user, %{password: ...})
      {:ok, {%User{}, [...]}}

      iex> update_user_password(user, %{password: "too short"})
      {:error, %Ecto.Changeset{}}

  """
  def update_user_password(user, attrs) do
    user
    |> User.password_changeset(attrs)
    |> update_user_and_delete_all_tokens()
  end

  ## Session

  @doc """
  Generates a session token.
  """
  def generate_user_session_token(user) do
    {token, user_token} = UserToken.build_session_token(user)
    Repo.insert!(user_token)
    token
  end

  @doc """
  Gets the user with the given signed token.

  If the token is valid `{user, token_inserted_at}` is returned, otherwise `nil` is returned.
  """
  def get_user_by_session_token(token) do
    {:ok, query} = UserToken.verify_session_token_query(token)
    Repo.one(query)
  end

  @doc """
  Gets the user with the given magic link token.
  """
  def get_user_by_magic_link_token(token) do
    with {:ok, query} <- UserToken.verify_magic_link_token_query(token),
         {user, _token} <- Repo.one(query) do
      user
    else
      _ -> nil
    end
  end

  @doc """
  Logs the user in by magic link.

  There are three cases to consider:

  1. The user has already confirmed their email. They are logged in
     and the magic link is expired.

  2. The user has not confirmed their email and no password is set.
     In this case, the user gets confirmed, logged in, and all tokens -
     including session ones - are expired. In theory, no other tokens
     exist but we delete all of them for best security practices.

  3. The user has not confirmed their email but a password is set.
     This cannot happen in the default implementation but may be the
     source of security pitfalls. See the "Mixing magic link and password registration" section of
     `mix help phx.gen.auth`.
  """
  def login_user_by_magic_link(token) do
    # A token that is not even well formed finds nobody either.
    found =
      with {:ok, query} <- UserToken.verify_magic_link_token_query(token), do: Repo.one(query)

    case found do
      # Prevent session fixation attacks by disallowing magic links for unconfirmed users with password
      {%User{confirmed_at: nil, hashed_password: hash}, _token} when not is_nil(hash) ->
        raise """
        magic link log in is not allowed for unconfirmed users with a password set!

        This cannot happen with the default implementation, which indicates that you
        might have adapted the code to a different use case. Please make sure to read the
        "Mixing magic link and password registration" section of `mix help phx.gen.auth`.
        """

      {%User{confirmed_at: nil} = user, _token} ->
        user
        |> User.confirm_changeset()
        |> update_user_and_delete_all_tokens()

      {user, token} ->
        Repo.delete!(token)
        {:ok, {user, []}}

      not_found when not_found in [nil, :error] ->
        {:error, :not_found}
    end
  end

  @doc ~S"""
  Delivers the update email instructions to the given user.

  ## Examples

      iex> deliver_user_update_email_instructions(user, current_email, &url(~p"/users/settings/confirm-email/#{&1}"))
      {:ok, %{to: ..., body: ...}}

  """
  def deliver_user_update_email_instructions(%User{} = user, current_email, update_email_url_fun)
      when is_function(update_email_url_fun, 1) do
    token = insert_email_token(user, "change:#{current_email}")
    UserNotifier.deliver_update_email_instructions(user, update_email_url_fun.(token))
  end

  @doc """
  Delivers the magic link login instructions to the given user.
  """
  def deliver_login_instructions(%User{} = user, magic_link_url_fun)
      when is_function(magic_link_url_fun, 1) do
    token = insert_email_token(user, "login")
    UserNotifier.deliver_login_instructions(user, magic_link_url_fun.(token))
  end

  ## Signing in

  @typep refused :: {:error, {:retry_after, pos_integer()}}

  @doc """
  Signs in with a password. One IP address may try 10 times a minute, and an address that failed
  5 times in a row waits longer each time (`Busybody.Attempts.back_off/1`). Each sign-in and
  each failure goes in the audit log; a refused attempt does not.
  """
  @spec sign_in_with_password(String.t(), String.t(), ip :: String.t()) ::
          {:ok, User.t()} | {:error, :invalid} | refused()
  def sign_in_with_password(email, password, ip) do
    # Hashed, so that the table holds no address, nor a password typed in the wrong field.
    account = "sign-in:" <> Base.encode64(:crypto.hash(:sha256, String.downcase(email)))

    with :ok <- Attempts.limit("sign-in-ip:" <> ip, 10, 60),
         :ok <- Attempts.back_off(account) do
      if user = get_user_by_email_and_password(email, password) do
        Attempts.clear(account)
        signed_in(user, "password", ip)
      else
        wrong_password(email, ip)
      end
    end
  end

  defp wrong_password(email, ip) do
    subject = if user = get_user_by_email(email), do: user.email, else: "unknown address"
    Audit.log!(nil, "user.sign_in_failed", subject, %{method: "password", ip: ip})
    {:error, :invalid}
  end

  @doc """
  Signs in with a link from `deliver_login_instructions/2`, an invitation or the setup link. One
  IP address may try 5 times an hour.
  """
  @spec sign_in_with_link(token :: String.t(), ip :: String.t()) ::
          {:ok, {User.t(), [UserToken.t()]}} | {:error, :invalid} | refused()
  def sign_in_with_link(token, ip) do
    with :ok <- Attempts.limit("link-ip:" <> ip, 5, 3600) do
      case login_user_by_magic_link(token) do
        {:ok, {user, expired_tokens}} ->
          {:ok, user} = signed_in(user, "link", ip)
          {:ok, {user, expired_tokens}}

        {:error, :not_found} ->
          Audit.log!(nil, "user.sign_in_failed", "unknown link", %{method: "link", ip: ip})
          {:error, :invalid}
      end
    end
  end

  @doc """
  Emails a sign-in link if a user has this address, and says nothing either way. One IP address
  may ask 5 times an hour.
  """
  @spec request_sign_in_link(String.t(), ip :: String.t(), (String.t() -> String.t())) ::
          :ok | refused()
  def request_sign_in_link(email, ip, magic_link_url_fun) do
    with :ok <- Attempts.limit("link-request-ip:" <> ip, 5, 3600) do
      if user = get_user_by_email(email), do: deliver_login_instructions(user, magic_link_url_fun)
      :ok
    end
  end

  defp signed_in(user, method, ip) do
    Audit.log!(Scope.for_user(user), "user.sign_in", user.email, %{method: method, ip: ip})
    {:ok, user}
  end

  @doc """
  Deletes the signed token with the given context.
  """
  def delete_user_session_token(token) do
    Repo.delete_all(from(UserToken, where: [token: ^token, context: "session"]))
    :ok
  end

  ## Token helper

  defp insert_email_token(user, context) do
    {encoded_token, user_token} = UserToken.build_email_token(user, context)
    Repo.insert!(user_token)
    encoded_token
  end

  defp update_user_and_delete_all_tokens(changeset) do
    Repo.transact(fn ->
      with {:ok, user} <- Repo.update(changeset) do
        tokens_to_expire = Repo.all_by(UserToken, user_id: user.id)

        Repo.delete_all(from(t in UserToken, where: t.id in ^Enum.map(tokens_to_expire, & &1.id)))

        {:ok, {user, tokens_to_expire}}
      end
    end)
  end
end
