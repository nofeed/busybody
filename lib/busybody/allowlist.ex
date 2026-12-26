defmodule Busybody.Allowlist do
  @moduledoc """
  Values that no blocklist may contain, whatever the sources say.

  Anyone can report a value to a community feed, so a mistake or an attack could otherwise block a
  customer's own network or a service that everybody uses. An address covers every network that
  overlaps it. A domain that a person adds covers its subdomains; one that ships with busybody does
  not, because malware does sit on the subdomains of shared hosts.
  """

  import Ecto.Query

  alias Busybody.Accounts.{Scope, User}
  alias Busybody.Allowlist.Entry
  alias Busybody.Audit
  alias Busybody.Extractor
  alias Busybody.Intel
  alias Busybody.Intel.Normalise
  alias Busybody.Repo
  alias Busybody.Storable

  @presets_file "priv/allowlist.csv"
  @external_resource @presets_file
  @presets for line <- File.stream!(@presets_file),
               not String.starts_with?(line, "#"),
               do: line |> String.trim() |> String.split(",", parts: 2) |> List.to_tuple()

  @doc "Replaces the entries that ship with busybody by those of this version."
  @spec install_presets() :: :ok
  def install_presets do
    rows =
      for {value, name} <- @presets do
        {:ok, type, value, _tags} = Normalise.classify(value)
        row(%{type: type, value: value}, name, true)
      end

    {:ok, :ok} =
      Repo.transact(fn ->
        Repo.delete_all(from e in Entry, where: e.preset)
        Repo.insert_all(Entry, rows)
        {:ok, :ok}
      end)

    :ok
  end

  @doc "The entries that people added, by name."
  @spec list_added() :: [Entry.t()]
  def list_added,
    do: Repo.all(from e in Entry, where: not e.preset, order_by: [e.name, e.type, e.value])

  @doc "The names in the list that ships with busybody, with the number of entries of each."
  @spec count_presets() :: [{String.t(), pos_integer()}]
  def count_presets do
    Repo.all(
      from e in Entry,
        where: e.preset,
        group_by: e.name,
        order_by: e.name,
        select: {e.name, count()}
    )
  end

  @spec add(Scope.t(), [Extractor.match()], String.t()) ::
          :ok | {:error, :name | {:host_bits, pasted :: String.t(), network :: String.t()}}
  def add(%Scope{user: %User{role: :admin}} = scope, matches, name) do
    with :ok <- check_name(name),
         :ok <- Extractor.check_host_bits(matches),
         do: insert(scope, matches, name)
  end

  defp check_name(name) do
    if String.length(name) <= 100 and Storable.check(name) == :ok, do: :ok, else: {:error, :name}
  end

  defp insert(scope, matches, name) do
    rows = Enum.map(matches, &row(&1, name, false))

    {:ok, :ok} =
      Repo.transact(fn ->
        Repo.insert_chunks(Entry, rows,
          on_conflict: {:replace, [:name, :updated_at]},
          conflict_target: [:type, :value, :preset]
        )

        Audit.log!(scope, "allowlist.add", name, %{values: Enum.map(rows, & &1.value)})
        {:ok, :ok}
      end)

    :ok
  end

  @doc "Removes an entry that a person added. One that is already gone is fine."
  @spec remove(Scope.t(), String.t()) :: :ok
  def remove(%Scope{user: %User{role: :admin}} = scope, id) do
    {:ok, :ok} =
      Repo.transact(fn ->
        removed = from e in Entry, where: e.id == ^id and not e.preset, select: e

        with {1, [entry]} <- Repo.delete_all(removed),
             do: Audit.log!(scope, "allowlist.remove", entry.name, %{values: [entry.value]})

        {:ok, :ok}
      end)

    :ok
  end

  defp row(%{type: type, value: value}, name, preset) do
    now = DateTime.utc_now()

    %{
      type: type,
      value: value,
      ip: Intel.ip(type, value),
      name: name,
      preset: preset,
      inserted_at: now,
      updated_at: now
    }
  end

  @doc "In a query, the domains that a domain is under: `b.com` and `com` for `a.b.com`."
  defmacro parents(domain) do
    quote do
      fragment(
        """
        ARRAY(SELECT array_to_string((string_to_array(?, '.'))[i:], '.')
              FROM generate_series(2, cardinality(string_to_array(?, '.'))) AS i)
        """,
        unquote(domain),
        unquote(domain)
      )
    end
  end

  @doc "The entry that keeps a value off the blocklists, or nil."
  @spec covering(Normalise.type(), String.t()) :: Entry.t() | nil
  def covering(type, value), do: covering([%{type: type, value: value}])[{type, value}]

  @doc "The entries that keep values off the blocklists, by the type and value they cover."
  @spec covering([%{:type => Normalise.type(), :value => String.t(), optional(atom()) => term()}]) ::
          %{{Normalise.type(), String.t()} => Entry.t()}
  def covering(values) do
    types = Enum.map(values, &Atom.to_string(&1.type))
    ips = Enum.map(values, &Intel.ip(&1.type, &1.value))

    [covers_subdomains() | covers()]
    |> Enum.flat_map(fn cover ->
      Repo.all(
        from i in fragment(
               "SELECT * FROM unnest(?::text[], ?::text[], ?::inet[]) AS item(type, value, ip)",
               ^types,
               ^Enum.map(values, & &1.value),
               type(^ips, {:array, Intel.Inet})
             ),
             as: :item,
             inner_lateral_join: e in subquery(from e in Entry, where: ^cover),
             on: true,
             select: {i.type, i.value, e}
      )
    end)
    |> Enum.sort_by(fn {_type, _value, entry} -> {entry.preset, entry.id} end, :desc)
    |> Map.new(fn {type, value, entry} -> {{String.to_existing_atom(type), value}, entry} end)
  end

  @doc """
  The ways an entry can cover the parent query's `:item`, but for the subdomains of own domains.

  They are separate so that a query can exclude them one by one, which lets PostgreSQL use an index
  for each.
  """
  @spec covers() :: [Ecto.Query.dynamic_expr()]
  def covers do
    [
      dynamic([e], e.type == parent_as(:item).type and e.value == parent_as(:item).value),
      dynamic([e], fragment("? && ?", e.ip, parent_as(:item).ip))
    ]
  end

  defp covers_subdomains do
    dynamic(
      [e],
      e.type == :domain and not e.preset and parent_as(:item).type == e.type and
        fragment("? = ANY (?)", e.value, parents(parent_as(:item).value))
    )
  end
end
