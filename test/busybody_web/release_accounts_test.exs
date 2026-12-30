defmodule BusybodyWeb.ReleaseAccountsTest do
  # Not async: the commands load the keys, which are global.
  use BusybodyWeb.ConnCase, async: false

  import Busybody.AccountsFixtures
  import ExUnit.CaptureIO
  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  alias Busybody.{Accounts, Audit, Release, Repo}
  alias Busybody.Accounts.{User, UserToken}

  setup do
    %{user: user_fixture()}
  end

  defp events(action), do: Repo.all_by(Audit.Event, action: action)

  test "sign_in_link prints a link that works once, and only its hash is kept", context do
    %{conn: conn, user: user} = context

    {output, log} =
      with_log([level: :debug], fn ->
        capture_io(fn -> assert Release.sign_in_link(user.email) == :ok end)
      end)

    [_, token] = Regex.run(~r"//localhost/users/log-in/([\w-]+)\n", output)
    refute log =~ token

    [event] = events("user.sign_in_link")
    assert %{actor: "server command", subject: subject, details: details} = event
    assert {subject, details} == {user.email, %{}}

    [stored] = Repo.all_by(UserToken, user_id: user.id, context: "login")
    assert stored.token == :crypto.hash(:sha256, Base.url_decode64!(token, padding: false))

    {:ok, _view, html} = live(conn, ~p"/users/log-in/#{token}")
    assert html =~ user.email
    assert {:ok, {%User{}, _tokens}} = Accounts.login_user_by_magic_link(token)
    assert Accounts.login_user_by_magic_link(token) == {:error, :not_found}
  end

  test "sign_in_link still asks for the second step, until reset_two_step", %{user: user} do
    user |> Ecto.Changeset.change(two_step: %{"secret" => "x"}) |> Repo.update!()

    link = fn ->
      output = capture_io(fn -> Release.sign_in_link(user.email) end)
      [token] = Regex.run(~r"[\w-]{43}", output)
      Accounts.sign_in_with_link(token, "192.0.2.1")
    end

    assert {:code_needed, _user} = link.()
    assert capture_io(fn -> Release.reset_two_step(user.email) end) =~ "is off for #{user.email}"
    assert Repo.reload!(user).two_step == nil
    assert [%{actor: "server command"}] = events("user.two_step_reset")
    assert {:ok, _user} = link.()
  end

  test "reset_two_step ends the sessions, and keeps a link made before it", %{user: user} do
    session = Accounts.generate_user_session_token(user)
    {:ok, link} = Accounts.create_server_sign_in_token(user.email)

    capture_io(fn -> assert Release.reset_two_step(user.email) == :ok end)

    assert Accounts.get_user_by_session_token(session) == nil
    assert {:ok, _user} = Accounts.sign_in_with_link(link, "192.0.2.1")
  end

  test "an address that nobody has changes nothing" do
    for command <- [&Release.sign_in_link/1, &Release.reset_two_step/1] do
      output = capture_io(fn -> assert command.("nobody@example.com") == {:error, :not_found} end)
      assert output =~ "No account has the address nobody@example.com."
    end

    assert events("user.sign_in_link") ++ events("user.two_step_reset") == []
  end
end
