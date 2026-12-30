defmodule Busybody.AccountsTwoStepTest do
  # Not async: one test changes the encryption key of the whole application.
  use Busybody.DataCase, async: false

  import Busybody.AccountsFixtures
  import Busybody.SecretsFixtures

  alias Busybody.Accounts
  alias Busybody.Accounts.User
  alias Busybody.Audit.Event

  @ip "203.0.113.7"

  setup do
    %{admin: set_password(user_fixture())}
  end

  defp events, do: Repo.all(from e in Event, order_by: e.id, select: {e.action, e.details})
  defp code(user), do: NimbleTOTP.verification_code(user.two_step["secret"])
  # The code before the present one, with at least a second left in which it works.
  defp previous_code(secret) do
    if rem(System.os_time(:second), 30) == 29, do: Process.sleep(1000)
    NimbleTOTP.verification_code(secret, time: System.os_time(:second) - 30)
  end

  defp reload(user), do: Repo.get!(User, user.id)

  describe "enable_two_step/3" do
    test "needs a right code, then returns 10 backup codes that are stored only as hashes" do
      user = user_fixture(%{role: :analyst})
      scope = user_scope_fixture(user)
      {secret, uri} = Accounts.new_two_step(user)
      assert uri =~ "otpauth://totp/busybody:"

      wrong = if NimbleTOTP.verification_code(secret) == "000000", do: "111111", else: "000000"
      assert Accounts.enable_two_step(scope, secret, wrong) == {:error, :invalid_code}

      refute Accounts.two_step?(reload(user))

      assert {:ok, codes} =
               Accounts.enable_two_step(scope, secret, NimbleTOTP.verification_code(secret))

      assert length(codes) == 10
      assert Enum.all?(codes, &(&1 =~ ~r/\A[a-z2-7]{4}-[a-z2-7]{4}\z/))

      %{two_step: %{"secret" => ^secret, "backup" => backup}} = reload(user)
      assert backup == Enum.map(codes, &:crypto.hash(:sha256, String.replace(&1, "-", "")))
      assert [{"user.two_step_on", %{}}] = events()
      assert Accounts.enable_two_step(scope, secret, "123456") == {:error, :already_on}
    end

    test "with the previous code leaves the present one to sign in with" do
      user = user_fixture(%{role: :analyst})
      {secret, _uri} = Accounts.new_two_step(user)
      scope = user_scope_fixture(user)

      assert {:ok, _codes} = Accounts.enable_two_step(scope, secret, previous_code(secret))
      code = NimbleTOTP.verification_code(secret)
      assert {:ok, _user} = Accounts.sign_in_with_code(user.id, code, "password", @ip)
    end
  end

  test "only admins must set it up" do
    refute Accounts.needs_two_step_setup?(user_fixture(%{role: :analyst}))
    assert Accounts.needs_two_step_setup?(%User{role: :admin, two_step: nil})
    refute Accounts.needs_two_step_setup?(user_fixture())
  end

  describe "signing in" do
    test "a password or link is not enough", %{admin: admin} do
      assert {:code_needed, %{id: id}} =
               Accounts.sign_in_with_password(admin.email, valid_user_password(), @ip)

      assert id == admin.id
      {token, _hashed} = generate_user_magic_link_token(admin)
      assert {:code_needed, {%{id: ^id}, _}} = Accounts.sign_in_with_link(token, @ip)
      assert events() == []
    end

    test "the code from the app works once", %{admin: admin} do
      code = code(admin)
      assert {:ok, %{id: id}} = Accounts.sign_in_with_code(admin.id, code, "password", @ip)
      assert id == admin.id
      assert Accounts.sign_in_with_code(admin.id, code, "password", @ip) == {:error, :used_code}

      assert events() == [
               {"user.sign_in", %{"method" => "password+code", "ip" => @ip}},
               {"user.sign_in_failed", %{"method" => "code", "ip" => @ip}}
             ]
    end

    test "the previous code leaves the present one", %{admin: admin} do
      previous = previous_code(admin.two_step["secret"])
      assert {:ok, _} = Accounts.sign_in_with_code(admin.id, previous, "password", @ip)
      assert {:ok, _} = Accounts.sign_in_with_code(admin.id, code(admin), "password", @ip)
    end

    test "used codes make the user wait, as wrong ones do", %{admin: admin} do
      code = code(admin)
      assert {:ok, _} = Accounts.sign_in_with_code(admin.id, code, "password", @ip)
      for _ <- 1..5, do: Accounts.sign_in_with_code(admin.id, code, "password", @ip)

      assert {:error, {:retry_after, _wait}} =
               Accounts.sign_in_with_code(admin.id, code, "password", @ip)
    end

    test "a backup code works once, in any case and with or without the hyphen", %{admin: admin} do
      assert {:ok, _} = Accounts.sign_in_with_code(admin.id, " ABCD-EFGH ", "link", @ip)
      assert Accounts.sign_in_with_code(admin.id, "abcdefgh", "link", @ip) == {:error, :invalid}
      assert reload(admin).two_step["backup"] == []
    end

    test "wrong codes make the user wait", %{admin: admin} do
      for _ <- 1..5, do: Accounts.sign_in_with_code(admin.id, "wrong", "password", @ip)

      assert {:error, {:retry_after, wait}} =
               Accounts.sign_in_with_code(admin.id, code(admin), "password", @ip)

      assert wait in 59..60
    end

    test "no code is right when the key cannot read the secret, or the user is gone", %{
      admin: admin
    } do
      unreadable = Plug.Crypto.encrypt(String.duplicate("x", 64), "encrypted map", %{})
      Repo.query!("UPDATE users SET two_step = $1 WHERE id = $2", [unreadable, admin.id])

      assert reload(admin).two_step == %{}
      assert Accounts.two_step?(reload(admin))

      assert Accounts.sign_in_with_code(admin.id, "abcd-efgh", "password", @ip) ==
               {:error, :invalid}

      assert Accounts.sign_in_with_code(-1, "abcd-efgh", "password", @ip) == {:error, :invalid}
    end
  end

  describe "reset_two_step/2" do
    test "lets another admin turn it off, and signs the user out", %{admin: admin} do
      other = user_scope_fixture()
      Accounts.generate_user_session_token(admin)
      assert {:ok, [_session]} = Accounts.reset_two_step(other, "#{admin.id}")
      refute Accounts.two_step?(reload(admin))
      assert [{"user.two_step_reset", %{}}] = events()
    end

    test "not for oneself", %{admin: admin} do
      assert Accounts.reset_two_step(user_scope_fixture(admin), "#{admin.id}") ==
               {:error, :not_allowed}
    end
  end

  @tag :tmp_dir
  @tag :capture_log
  test "secrets are encrypted again with a new key", %{admin: admin, tmp_dir: dir} do
    key_file_fixture(dir)
    # The fixture encrypted it with the test key, which this ring does not have.
    admin =
      admin
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.force_change(:two_step, admin.two_step)
      |> Repo.update!()

    secret = admin.two_step["secret"]

    assert {:ok, %{key: new, unreadable: []}} = quietly(&Busybody.Release.rotate_key/0)
    [encrypted] = Repo.all(from u in "users", where: u.id == ^admin.id, select: u.two_step)
    assert Busybody.Secrets.key_id(encrypted) == {:ok, new}
    assert reload(admin).two_step["secret"] == secret
  end
end
