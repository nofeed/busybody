defmodule Busybody.Attempts do
  @moduledoc """
  Counts requests under a key, such as an IP address or an account, to slow down guessing.

  Each count is a row in the database, so counts hold across restarts. Rows older than a day are
  deleted by `Busybody.Attempts.PruneWorker`, which also ends every wait.
  """

  import Ecto.Query, only: [from: 2]

  alias Busybody.Intel.Normalise
  alias Busybody.Repo

  @kept_seconds 86_400
  @free_failures 5
  @max_wait_seconds 3600

  @type result :: :ok | {:error, {:retry_after, pos_integer()}}

  @doc "Counts a request under `key`, unless `max` were already counted in the last `seconds`."
  @spec limit(String.t(), pos_integer(), pos_integer()) :: result()
  def limit(key, max, seconds) do
    take(key, seconds, fn count, oldest, _newest ->
      if count < max, do: 0, else: remaining(oldest, seconds)
    end)
  end

  @doc """
  Limits what one IP address does. IPv6 addresses count by their /64, the smallest network that a
  customer gets.
  """
  @spec limit_ip(String.t(), ip :: String.t(), pos_integer(), pos_integer()) :: result()
  def limit_ip(name, ip, max, seconds), do: limit("#{name}:#{network(ip)}", max, seconds)

  defp network(ip) do
    if String.contains?(ip, ":") do
      {:ok, :ipv6_cidr, network, _tags} = Normalise.normalise(:ipv6_cidr, ip <> "/64")
      network
    else
      ip
    end
  end

  @doc """
  Counts an attempt that `clear/1` forgets once it succeeds. After 5 counted attempts, each one
  must wait after the one before: 1 minute, then 2, 4 and so on, up to an hour. An attempt
  refused this way is not counted, so trying during the wait does not make it longer.
  """
  @spec back_off(String.t()) :: result()
  def back_off(key) do
    take(key, @kept_seconds, fn count, _oldest, newest ->
      if count < @free_failures,
        do: 0,
        else: remaining(newest, min(60 * 2 ** (count - @free_failures), @max_wait_seconds))
    end)
  end

  @doc "Forgets what was counted under `key`."
  @spec clear(String.t()) :: :ok
  def clear(key) do
    Repo.delete_all(from a in "attempts", where: a.key == ^key)
    :ok
  end

  @doc "Deletes the counts that no longer matter."
  @spec prune() :: non_neg_integer()
  def prune do
    since = NaiveDateTime.add(NaiveDateTime.utc_now(), -@kept_seconds)
    {count, _} = Repo.delete_all(from a in "attempts", where: a.inserted_at < ^since)
    count
  end

  # The row goes in first, so that of two parallel attempts the later one sees the earlier: both
  # may be refused, but not both let through. A refused attempt takes its row back out.
  defp take(key, seconds, wait_seconds) do
    now = NaiveDateTime.utc_now()

    {1, [%{id: id}]} =
      Repo.insert_all("attempts", [%{key: key, inserted_at: now}], returning: [:id])

    {count, oldest, newest} =
      Repo.one(
        from a in "attempts",
          where:
            a.key == ^key and a.id != ^id and a.inserted_at > ^NaiveDateTime.add(now, -seconds),
          select: {count(), min(a.inserted_at), max(a.inserted_at)}
      )

    case wait_seconds.(count, oldest, newest) do
      0 ->
        :ok

      wait ->
        Repo.delete_all(from a in "attempts", where: a.id == ^id)
        {:error, {:retry_after, wait}}
    end
  end

  # Rounded up, so that a wait is over only when it says 0.
  defp remaining(time, seconds) do
    left =
      NaiveDateTime.diff(NaiveDateTime.add(time, seconds), NaiveDateTime.utc_now(), :millisecond)

    max(div(left + 999, 1000), 0)
  end
end
