defmodule Busybody.Repo do
  use Ecto.Repo,
    otp_app: :busybody,
    adapter: Ecto.Adapters.Postgres
end
