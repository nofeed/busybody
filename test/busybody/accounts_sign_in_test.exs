defmodule Busybody.AccountsSignInTest do
  use Busybody.DataCase, async: true

  import Busybody.AccountsFixtures

  alias Busybody.Accounts
  alias Busybody.Audit.Event

  @ip "203.0.113.7"

  setup do
    %{user: set_password(user_fixture(%{role: :analyst}))}
  end

  defp events,
    do:
      Repo.all(from e in Event, order_by: e.id, select: {e.actor, e.action, e.subject, e.details})

  describe "sign_in_with_password/3" do
    test "signs in and records it", %{user: user} do
      assert {:ok, %{id: id}} =
               Accounts.sign_in_with_password(user.email, valid_user_password(), @ip)

      assert id == user.id

      assert events() == [
               {user.email, "user.sign_in", user.email, %{"method" => "password", "ip" => @ip}}
             ]
    end

    test "records a failure without the actor, and without the address if nobody has it", %{
      user: user
    } do
      assert Accounts.sign_in_with_password(user.email, "wrong", @ip) == {:error, :invalid}

      assert Accounts.sign_in_with_password("nobody@example.com", "wrong", @ip) ==
               {:error, :invalid}

      details = %{"method" => "password", "ip" => @ip}

      assert events() == [
               {"not signed in", "user.sign_in_failed", user.email, details},
               {"not signed in", "user.sign_in_failed", "unknown address", details}
             ]
    end

    test "makes an address wait after 5 failures in a row, even with the right password", %{
      user: user
    } do
      for n <- 1..5,
          do:
            assert(
              Accounts.sign_in_with_password(user.email, "wrong", "10.0.0.#{n}") ==
                {:error, :invalid}
            )

      assert {:error, {:retry_after, wait}} =
               Accounts.sign_in_with_password(
                 String.upcase(user.email),
                 valid_user_password(),
                 @ip
               )

      assert wait in 59..60
      # The refusal is not recorded.
      assert length(events()) == 5
    end

    test "a sign-in starts the count again", %{user: user} do
      for _ <- 1..4, do: Accounts.sign_in_with_password(user.email, "wrong", "10.0.0.1")
      assert {:ok, _} = Accounts.sign_in_with_password(user.email, valid_user_password(), @ip)
      for _ <- 1..5, do: Accounts.sign_in_with_password(user.email, "wrong", "10.0.0.2")

      assert {:error, {:retry_after, _}} =
               Accounts.sign_in_with_password(user.email, valid_user_password(), @ip)
    end

    test "allows one IP address 10 tries a minute" do
      for n <- 1..10,
          do: Accounts.sign_in_with_password("user#{n}@example.com", "wrong", @ip)

      assert {:error, {:retry_after, wait}} =
               Accounts.sign_in_with_password("other@example.com", "wrong", @ip)

      assert wait in 59..60

      assert Accounts.sign_in_with_password("other@example.com", "wrong", "10.0.0.1") ==
               {:error, :invalid}
    end
  end

  describe "sign_in_with_link/2" do
    test "signs in once and records it", %{user: user} do
      {token, _hashed} = generate_user_magic_link_token(user)

      assert {:ok, {%{id: id}, _}} = Accounts.sign_in_with_link(token, @ip)
      assert id == user.id
      assert Accounts.sign_in_with_link(token, @ip) == {:error, :invalid}

      assert events() == [
               {user.email, "user.sign_in", user.email, %{"method" => "link", "ip" => @ip}},
               {"not signed in", "user.sign_in_failed", "unknown link",
                %{"method" => "link", "ip" => @ip}}
             ]
    end

    test "allows one IP address 5 tries an hour" do
      for _ <- 1..5, do: assert(Accounts.sign_in_with_link("wrong", @ip) == {:error, :invalid})

      assert {:error, {:retry_after, wait}} = Accounts.sign_in_with_link("wrong", @ip)
      assert wait in 3599..3600
    end
  end

  describe "request_sign_in_link/3" do
    test "sends a link 5 times an hour to one IP address", %{user: user} do
      url = fn token -> "[TOKEN]#{token}[TOKEN]" end

      for _ <- 1..5, do: assert(Accounts.request_sign_in_link(user.email, @ip, url) == :ok)
      assert {:error, {:retry_after, _}} = Accounts.request_sign_in_link(user.email, @ip, url)

      assert Repo.aggregate(from(t in Accounts.UserToken, where: t.context == "login"), :count) ==
               5
    end
  end
end
