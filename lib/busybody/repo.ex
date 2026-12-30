defmodule Busybody.Repo do
  use Ecto.Repo,
    otp_app: :busybody,
    adapter: Ecto.Adapters.Postgres

  @doc "Inserts any number of rows. One statement takes at most 65,535 parameters."
  @spec insert_chunks(module(), [map()], keyword()) :: :ok
  def insert_chunks(schema, rows, options),
    do: rows |> Enum.chunk_every(5_000) |> Enum.each(&insert_all(schema, &1, options))

  @doc "Replaces a time limit of the database role until the transaction ends."
  @spec put_time_limit(String.t(), milliseconds :: pos_integer()) :: Postgrex.Result.t()
  def put_time_limit(name, milliseconds),
    do: query!("SELECT set_config($1, $2, true)", [name, "#{milliseconds}"])
end
