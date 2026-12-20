defmodule BusybodyWeb.UserLive.IndexTest do
  use BusybodyWeb.ConnCase, async: true

  import Busybody.AccountsFixtures
  import Busybody.BlocklistsFixtures
  import Phoenix.LiveViewTest

  alias Busybody.Accounts

  test "nobody can register", %{conn: conn} do
    assert conn |> get("/users/register") |> response(404)
    {:ok, view, _html} = live(conn, ~p"/users/log-in")
    refute has_element?(view, "a", "Register")
  end

  test "needs a signed-in user", %{conn: conn} do
    assert {:error, {:redirect, %{to: "/users/log-in"}}} = live(conn, ~p"/users")
  end

  describe "an admin" do
    setup :register_and_log_in_user

    test "invites somebody, who signs in with the link", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/users")
      invite = &(view |> form("#invite-form", user: &1) |> render_submit())

      invite.(%{email: "nope", role: "analyst"})
      assert has_element?(view, "#invite-form", "must have the @ sign")

      invite.(%{email: "ann@example.com", role: "analyst"})
      assert has_element?(view, "#users tr", "ann@example.com")
      assert has_element?(view, "#users tr", "Has not signed in yet")

      [url] =
        view
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query("#link-url")
        |> Enum.map(&LazyHTML.text/1)

      {:ok, _view, html} = live(build_conn(), URI.parse(url).path)
      assert html =~ "ann@example.com"
    end

    test "changes roles, makes links and removes users", %{conn: conn} do
      user = user_fixture(%{role: :analyst})
      {:ok, view, _html} = live(conn, ~p"/users")
      click = &(view |> element("#user-#{user.id} button", &1) |> render_click())

      click.("Make admin")
      assert has_element?(view, "#user-#{user.id}", "Make analyst")
      click.("New sign-in link")
      assert has_element?(view, "#new-link", user.email)
      click.("Remove")
      refute has_element?(view, "#user-#{user.id}")
      refute has_element?(view, "#new-link")
    end

    test "cannot change themselves", %{conn: conn, user: user} do
      {:ok, view, _html} = live(conn, ~p"/users")
      refute has_element?(view, "#user-#{user.id} button")
      render_click(view, "remove", %{"id" => "#{user.id}"})
      assert has_element?(view, "#flash-error")
      assert Accounts.get_user!(user.id)
    end

    test "a user who is removed or changed is disconnected", %{conn: conn} do
      user = user_fixture(%{role: :admin})
      token = Accounts.generate_user_session_token(user)
      BusybodyWeb.Endpoint.subscribe("users_sessions:#{Base.url_encode64(token)}")
      {:ok, view, _html} = live(conn, ~p"/users")

      for button <- ["Make analyst", "Remove"] do
        view |> element("#user-#{user.id} button", button) |> render_click()
        assert_receive %Phoenix.Socket.Broadcast{event: "disconnect"}
      end
    end

    test "is told to set a password until there is one", %{conn: conn, user: user} do
      {:ok, view, _html} = live(conn, ~p"/")
      assert has_element?(view, "#no-password")
      user = set_password(user)
      {:ok, view, _html} = build_conn() |> log_in_user(user) |> live(~p"/")
      refute has_element?(view, "#no-password")
    end
  end

  describe "an analyst" do
    setup %{conn: conn} do
      user = user_fixture(%{role: :analyst})
      %{conn: log_in_user(conn, user), scope: user_scope_fixture(user)}
    end

    test "cannot open the page", %{conn: conn} do
      assert {:error, {:redirect, %{to: "/"}}} = live(conn, ~p"/users")
      {:ok, view, _html} = live(conn, ~p"/")
      refute has_element?(view, "#nav-users")
    end

    test "makes blocklists, but cannot delete them or replace their token", context do
      %{conn: conn, scope: scope} = context
      {blocklist, _token} = blocklist_fixture(scope)
      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      assert has_element?(view, "#edit")
      refute has_element?(view, "#delete")
      refute has_element?(view, "#rotate-token")
    end

    test "reads the allowlist, but cannot change it", %{conn: conn} do
      {:ok, view, _html} = live(conn, ~p"/allowlist")
      assert has_element?(view, "#admins-only")
      refute has_element?(view, "#allowlist-form")
    end

    @tag :capture_log
    test "gets nothing from an event that the page does not offer", context do
      %{conn: conn, scope: scope} = context
      Process.flag(:trap_exit, true)
      {blocklist, _token} = blocklist_fixture(scope)

      {:ok, view, _html} = live(conn, ~p"/blocklists/#{blocklist}")
      catch_exit(render_click(view, "delete", %{}))
      assert Busybody.Blocklists.get!(scope, "#{blocklist.id}")

      {:ok, view, _html} = live(conn, ~p"/allowlist")
      entry = %{"text" => "45.9.148.1", "name" => "Mine"}
      catch_exit(render_click(view, "add", %{"entry" => entry}))
      assert Busybody.Allowlist.list_added() == []
    end
  end
end
