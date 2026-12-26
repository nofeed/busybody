defmodule Busybody.Repo do
  use Ecto.Repo,
    otp_app: :busybody,
    adapter: Ecto.Adapters.Postgres

  @doc "Inserts any number of rows. One statement takes at most 65,535 parameters."
  @spec insert_chunks(module(), [map()], keyword()) :: :ok
  def insert_chunks(schema, rows, options),
    do: rows |> Enum.chunk_every(5_000) |> Enum.each(&insert_all(schema, &1, options))
end
