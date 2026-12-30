defmodule Busybody.Accounts do
  @moduledoc """
  The Accounts context.
  """

  import Ecto.Query, warn: false
  alias Busybody.Repo

  alias Busybody.Accounts.{Scope, User, UserNotifier, UserToken}
  alias Busybody.{Attempts, Audit, Storable}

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
    if Storable.check(email) == :ok, do: Repo.get_by(User, email: email)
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
    user = get_user_by_email(email)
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

  @doc "Lets somebody with access to the server sign in as the user, once and for 15 minutes."
  @spec create_server_sign_in_token(email :: String.t()) ::
          {:ok, token :: String.t()} | {:error, :not_found}
  def create_server_sign_in_token(email),
    do: change_from_server(email, "user.sign_in_link", &insert_email_token(&1, "login"))

  @doc "Turns off the two-step sign-in of a user whom no admin can help, such as the last admin."
  @spec reset_two_step_from_server(email :: String.t()) ::
          {:ok, User.t()} | {:error, :not_found}
  def reset_two_step_from_server(email),
    do: change_from_server(email, "user.two_step_reset", &clear_two_step/1)

  defp change_from_server(email, action, change) do
    Repo.transact(fn ->
      if user = get_user_by_email(email) do
        result = change.(user)
        Audit.log!(:server, action, user.email)
        {:ok, result}
      else
        {:error, :not_found}
      end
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
           {:ok, changed} <- Repo.update(User.email_changeset(user, %{email: email})),
           {_count, _result} <-
             Repo.delete_all(from(UserToken, where: [user_id: ^user.id, context: ^context])) do
        Audit.log!(Scope.for_user(user), "user.change_email", email, %{from: user.email})
        {:ok, changed}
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
    Repo.transact(fn ->
      changeset = User.password_changeset(user, attrs)

      with {:ok, changed} <- update_user_and_delete_all_tokens(changeset) do
        Audit.log!(Scope.for_user(user), "user.change_password", user.email)
        {:ok, changed}
      end
    end)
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

  A user with two-step sign-in is not signed in yet: `sign_in_with_code/4` finishes.
  """
  @spec sign_in_with_password(String.t(), String.t(), ip :: String.t()) ::
          {:ok, User.t()} | {:code_needed, User.t()} | {:error, :invalid} | refused()
  def sign_in_with_password(email, password, ip) do
    # Hashed, so that the table holds no address, nor a password typed in the wrong field.
    account = "sign-in:" <> Base.encode64(:crypto.hash(:sha256, String.downcase(email)))

    with :ok <- Attempts.limit_ip("sign-in-ip", ip, 10, 60),
         :ok <- Attempts.back_off(account) do
      if user = get_user_by_email_and_password(email, password) do
        Attempts.clear(account)
        first_step_done(user, "password", ip)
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
  IP address may try 5 times an hour. Like `sign_in_with_password/3`, it may need a code.
  """
  @spec sign_in_with_link(token :: String.t(), ip :: String.t()) ::
          {:ok | :code_needed, {User.t(), [UserToken.t()]}} | {:error, :invalid} | refused()
  def sign_in_with_link(token, ip) do
    with :ok <- Attempts.limit_ip("link-ip", ip, 5, 3600) do
      case login_user_by_magic_link(token) do
        {:ok, {user, expired_tokens}} ->
          {status, user} = first_step_done(user, "link", ip)
          {status, {user, expired_tokens}}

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
    with :ok <- Attempts.limit_ip("link-request-ip", ip, 5, 3600) do
      if user = get_user_by_email(email), do: deliver_login_instructions(user, magic_link_url_fun)
      :ok
    end
  end

  defp first_step_done(user, method, ip),
    do: if(two_step?(user), do: {:code_needed, user}, else: signed_in(user, method, ip))

  defp signed_in(user, method, ip) do
    Audit.log!(Scope.for_user(user), "user.sign_in", user.email, %{method: method, ip: ip})
    {:ok, user}
  end

  ## Two-step sign-in

  @doc "Whether the user enters a code after the password or the link."
  @spec two_step?(User.t()) :: boolean()
  def two_step?(%User{two_step: two_step}), do: not is_nil(two_step)

  @doc "Whether the user must set up two-step sign-in before anything else, as admins must."
  @spec needs_two_step_setup?(User.t()) :: boolean()
  def needs_two_step_setup?(%User{role: role} = user), do: role == :admin and not two_step?(user)

  @doc "A new secret for `enable_two_step/3`, and the address that gives it to an authenticator app."
  @spec new_two_step(User.t()) :: {secret :: binary(), uri :: String.t()}
  def new_two_step(%User{email: email}) do
    secret = NimbleTOTP.secret()
    {secret, NimbleTOTP.otpauth_uri("busybody:" <> email, secret, issuer: "busybody")}
  end

  @doc """
  Turns on two-step sign-in with `secret`, once `code` shows that the app has it. Returns 10
  backup codes, which each work once and are stored only as hashes.
  """
  @spec enable_two_step(Scope.t(), secret :: binary(), code :: String.t()) ::
          {:ok, [String.t()]} | {:error, :invalid_code | :already_on}
  def enable_two_step(%Scope{user: %User{id: id}} = scope, secret, code) do
    Repo.transact(fn ->
      user = Repo.one!(from u in User, where: u.id == ^id, lock: "FOR UPDATE")

      cond do
        two_step?(user) ->
          {:error, :already_on}

        time = code_time(secret, normalize_code(code), System.os_time(:second), nil) ->
          turn_on_two_step(scope, user, secret, time)

        true ->
          {:error, :invalid_code}
      end
    end)
  end

  defp turn_on_two_step(scope, user, secret, code_time) do
    codes = for _ <- 1..10, do: Base.encode32(:crypto.strong_rand_bytes(5), case: :lower)
    backup = Enum.map(codes, &:crypto.hash(:sha256, &1))
    put_two_step(user, %{"secret" => secret, "used_at" => code_time, "backup" => backup})
    Audit.log!(scope, "user.two_step_on", user.email)
    {:ok, Enum.map(codes, &(String.slice(&1, 0, 4) <> "-" <> String.slice(&1, 4, 4)))}
  end

  @doc """
  Finishes a sign-in with a code from the authenticator app, or with a backup code, which then
  stops working. Wrong and used codes make the user wait as wrong passwords do. `method` is how the
  first step was made, for the audit log.
  """
  @spec sign_in_with_code(
          user_id :: integer(),
          String.t(),
          method :: String.t(),
          ip :: String.t()
        ) ::
          {:ok, User.t()} | {:error, :invalid | :already_used} | refused()
  def sign_in_with_code(user_id, code, method, ip) do
    key = "code:#{user_id}"

    with :ok <- Attempts.back_off(key) do
      case use_code(user_id, normalize_code(code)) do
        {:ok, user} ->
          Attempts.clear(key)
          signed_in(user, method <> "+code", ip)

        {:error, reason} ->
          wrong_code(user_id, ip)
          {:error, reason}
      end
    end
  end

  defp wrong_code(user_id, ip) do
    subject = if user = Repo.get(User, user_id), do: user.email, else: "unknown user"
    Audit.log!(nil, "user.sign_in_failed", subject, %{method: "code", ip: ip})
  end

  # The lock keeps a code from being used twice at once.
  defp use_code(user_id, code), do: Repo.transact(fn -> use_locked_code(user_id, code) end)

  defp use_locked_code(user_id, code) do
    user = Repo.one(from u in User, where: u.id == ^user_id, lock: "FOR UPDATE")
    now = System.os_time(:second)

    case user do
      %User{two_step: %{"secret" => secret, "used_at" => used_at, "backup" => backup} = two_step} ->
        hash = :crypto.hash(:sha256, code)

        cond do
          time = code_time(secret, code, now, used_at) ->
            {:ok, put_two_step(user, %{two_step | "used_at" => time})}

          code_time(secret, code, now, nil) ->
            {:error, :already_used}

          hash in backup ->
            {:ok, put_two_step(user, %{two_step | "backup" => backup -- [hash]})}

          true ->
            {:error, :invalid}
        end

      # No user, no two-step sign-in, or a map the key cannot read.
      _other ->
        {:error, :invalid}
    end
  end

  # The code of the last 30 seconds works too, for a slow typist or a clock that is a little off.
  defp code_time(secret, code, now, used_at),
    do: Enum.find([now, now - 30], &NimbleTOTP.valid?(secret, code, time: &1, since: used_at))

  defp put_two_step(user, two_step),
    do: user |> Ecto.Changeset.change(two_step: two_step) |> Repo.update!()

  defp normalize_code(code), do: code |> String.downcase() |> String.replace(~r/[\s-]/u, "")

  @doc """
  Turns off another user's two-step sign-in, when they lost their app and their backup codes.
  Signs them out, and returns the sessions they had, to disconnect.
  """
  @spec reset_two_step(Scope.t(), id :: String.t()) ::
          {:ok, [UserToken.t()]} | {:error, :not_allowed}
  def reset_two_step(%Scope{} = scope, id) do
    change_other_user(scope, id, "user.two_step_reset", %{}, fn user ->
      clear_two_step(user)

      {_count, sessions} =
        Repo.delete_all(
          from t in UserToken,
            where: t.user_id == ^user.id and t.context == "session",
            select: t
        )

      sessions
    end)
  end

  defp clear_two_step(user), do: put_two_step(user, nil)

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
