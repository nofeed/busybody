defmodule BusybodyWeb.HealthController do
  @moduledoc "Says whether busybody runs and reaches its database, and nothing else."

  use BusybodyWeb, :controller

  alias Busybody.Repo

  def show(conn, _params) do
    case Repo.query("SELECT 1") do
      {:ok, _result} -> text(conn, "ok")
      {:error, _reason} -> conn |> put_status(503) |> text("unavailable")
    end
  end
end
