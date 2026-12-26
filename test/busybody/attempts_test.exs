defmodule Busybody.AttemptsTest do
  use Busybody.DataCase, async: true

  alias Busybody.Attempts

  # Counts an attempt `seconds_ago`, as if it had been made then.
  defp past(key, seconds_ago) do
    at = NaiveDateTime.add(NaiveDateTime.utc_now(), -seconds_ago)
    Repo.insert_all("attempts", [%{key: key, inserted_at: at}])
  end

  defp count(key), do: Repo.aggregate(from(a in "attempts", where: a.key == ^key), :count)

  test "limit_ip/4 counts an IPv4 address alone, and IPv6 addresses by their /64" do
    assert Attempts.limit_ip("test", "198.51.100.1", 1, 60) == :ok
    assert Attempts.limit_ip("test", "198.51.100.2", 1, 60) == :ok
    assert {:error, _wait} = Attempts.limit_ip("test", "198.51.100.2", 1, 60)

    assert Attempts.limit_ip("test", "2001:db8:0:1::1", 1, 60) == :ok
    assert {:error, _wait} = Attempts.limit_ip("test", "2001:db8:0:1:ffff::2", 1, 60)
    assert Attempts.limit_ip("test", "2001:db8:0:2::1", 1, 60) == :ok
    assert Attempts.limit_ip("test", "::1", 1, 60) == :ok
  end

  describe "limit/3" do
    test "allows the maximum, then says when the oldest count runs out" do
      past("ip", 30)
      past("ip", 10)

      assert Attempts.limit("ip", 3, 60) == :ok
      assert {:error, {:retry_after, wait}} = Attempts.limit("ip", 3, 60)
      assert wait in 29..31
      assert count("ip") == 3
    end

    test "forgets counts older than the window, and keeps keys apart" do
      past("ip", 61)
      past("other", 1)

      assert Attempts.limit("ip", 1, 60) == :ok
      assert {:error, {:retry_after, _}} = Attempts.limit("ip", 1, 60)
    end
  end

  describe "back_off/1" do
    test "allows 5 attempts in a row, then waits a minute after the last" do
      for _ <- 1..5, do: assert(Attempts.back_off("account") == :ok)

      assert {:error, {:retry_after, wait}} = Attempts.back_off("account")
      assert wait in 59..60
    end

    test "doubles the wait with each attempt, up to an hour" do
      for _ <- 1..6, do: past("six", 100)
      for _ <- 1..7, do: past("seven", 100)
      for _ <- 1..20, do: past("twenty", 3500)

      assert {:error, {:retry_after, wait}} = Attempts.back_off("six")
      assert wait in 19..21
      assert {:error, {:retry_after, wait}} = Attempts.back_off("seven")
      assert wait in 139..141
      assert {:error, {:retry_after, wait}} = Attempts.back_off("twenty")
      assert wait in 99..101
    end

    test "allows the next attempt once the wait is over" do
      for _ <- 1..5, do: past("account", 61)

      assert Attempts.back_off("account") == :ok
    end

    test "a refused attempt does not make the wait longer" do
      for _ <- 1..5, do: past("account", 30)

      assert {:error, {:retry_after, wait}} = Attempts.back_off("account")
      assert wait in 29..31
      assert {:error, {:retry_after, ^wait}} = Attempts.back_off("account")
      assert count("account") == 5
    end

    test "clear/1 starts again" do
      for _ <- 1..5, do: past("account", 1)

      assert Attempts.clear("account") == :ok
      assert Attempts.back_off("account") == :ok
    end
  end

  test "prune/0 deletes counts older than a day" do
    past("old", 86_401)
    past("new", 86_000)

    assert Attempts.prune() == 1
    assert count("old") == 0
    assert count("new") == 1
  end
end
