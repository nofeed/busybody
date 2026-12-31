defmodule Busybody.AccountsUsersTest do
  use Busybody.DataCase, async: true

  import Busybody.AccountsFixtures

  alias Busybody.Accounts
  alias Busybody.Accounts.{User, UserToken}
  alias Busybody.{Allowlist, Blocklists}
  alias Busybody.Audit.Event

  setup do
    %{
      admin: user_scope_fixture(),
      analyst: user_scope_fixture(user_fixture(%{role: :analyst}))
    }
  end

  defp events, do: Repo.all(from e in Event, order_by: e.id, select: {e.action, e.subject})

  defp make_older(user, hours) do
    inserted_at = DateTime.add(DateTime.utc_now(:second), -hours, :hour)

    Repo.update_all(from(t in UserToken, where: t.user_id == ^user.id),
      set: [inserted_at: inserted_at]
    )
  end

  describe "the first admin" do
    test "is needed until an admin has signed in" do
      Repo.delete_all(User)
      token = Accounts.create_first_admin_token("boss@example.com")
      refute Accounts.admin_signed_in?()

      # Starting again makes another link for the same user.
      again = Accounts.create_first_admin_token("boss@example.com")
      assert Repo.aggregate(User, :count) == 1
      assert events() == [{"user.first_admin", "boss@example.com"}]

      assert {:ok, {%{role: :admin}, _}} = Accounts.login_user_by_magic_link(token)
      assert Accounts.admin_signed_in?()
      assert Accounts.login_user_by_magic_link(again) == {:error, :not_found}
    end

    test "has 15 minutes" do
      token = Accounts.create_first_admin_token("boss@example.com")
      "boss@example.com" |> Accounts.get_user_by_email() |> make_older(1)
      assert Accounts.login_user_by_magic_link(token) == {:error, :not_found}
    end
  end

  describe "an invitation" do
    test "signs the new user in once, within a day", %{admin: admin} do
      {:ok, {user, token}} = Accounts.invite_user(admin, %{"email" => "ann@example.com"})
      assert %{role: :analyst, confirmed_at: nil} = user
      make_older(user, 23)
      assert {:ok, {%{confirmed_at: %DateTime{}}, _}} = Accounts.login_user_by_magic_link(token)
      assert Accounts.login_user_by_magic_link(token) == {:error, :not_found}
      assert {"user.invite", "ann@example.com"} in events()
    end

    test "expires, and a new link replaces the old one", %{admin: admin} do
      {:ok, {user, old}} = Accounts.invite_user(admin, %{"email" => "ann@example.com"})
      {:ok, {_user, new}} = Accounts.create_sign_in_token(admin, "#{user.id}")
      refute Accounts.get_user_by_magic_link_token(old)
      assert Accounts.get_user_by_magic_link_token(new)
      make_older(user, 25)
      refute Accounts.get_user_by_magic_link_token(new)
    end

    test "needs a valid new address and a known role", %{admin: admin} do
      for attrs <- [
            %{"email" => admin.user.email},
            %{"email" => "nope"},
            %{"email" => "ann@example.com", "role" => "owner"}
          ],
          do: assert({:error, %Ecto.Changeset{}} = Accounts.invite_user(admin, attrs))
    end
  end

  test "an admin changes roles and removes users", %{admin: admin, analyst: analyst} do
    id = "#{analyst.user.id}"
    session = Accounts.generate_user_session_token(analyst.user)
    assert {:ok, [%{token: ^session}]} = Accounts.update_role(admin, id, :admin)
    assert {%{role: :admin}, _} = Accounts.get_user_by_session_token(session)

    assert {:ok, [%{token: ^session}]} = Accounts.remove_user(admin, id)
    refute Accounts.get_user_by_session_token(session)
    assert Accounts.remove_user(admin, id) == {:error, :not_allowed}
    assert [{"user.change_role", _}, {"user.remove", _}] = events()
  end

  test "nobody changes themselves, so there is always an admin", %{admin: admin} do
    id = "#{admin.user.id}"
    assert Accounts.remove_user(admin, id) == {:error, :not_allowed}
    assert Accounts.update_role(admin, id, :analyst) == {:error, :not_allowed}
  end

  test "somebody who is no longer an admin can do nothing", %{admin: admin, analyst: analyst} do
    Repo.update_all(from(u in User, where: u.id == ^admin.user.id), set: [role: :analyst])
    assert Accounts.remove_user(admin, "#{analyst.user.id}") == {:error, :not_allowed}
  end

  test "analysts cannot do what is for admins", %{admin: admin, analyst: analyst} do
    {:ok, blocklist, _token} = Blocklists.create(analyst, %{name: "A", slug: "analyst-list"}, 0)
    id = "#{admin.user.id}"

    for forbidden <- [
          fn -> Accounts.list_users(analyst) end,
          fn -> Accounts.invite_user(analyst, %{"email" => "ann@example.com"}) end,
          fn -> Accounts.create_sign_in_token(analyst, id) end,
          fn -> Accounts.update_role(analyst, id, :analyst) end,
          fn -> Accounts.remove_user(analyst, id) end,
          fn -> Allowlist.add(analyst, [%{type: :ipv4, value: "8.8.8.8"}], "Mine") end,
          fn -> Allowlist.remove(analyst, "1") end,
          fn -> Blocklists.rotate_token(analyst, blocklist) end,
          fn -> Blocklists.delete(analyst, blocklist) end
        ],
        do: assert_raise(FunctionClauseError, forbidden)
  end
end
