defmodule Busybody.Sources.Connectors.Taxii do
  @moduledoc """
  A collection of a TAXII 2.1 server, read with deniro and decoded with stix.

  The URL is that of an API root, or of the server's discovery (a path that ends in `/taxii2/`, or
  none), whose default API root is then used. Every request goes through
  `Busybody.Sources.HTTP.attach/1`.

  Indicators whose pattern stix can parse become reports on the values they compare, partial
  where the pattern ANDs a value with another condition (see `Busybody.Stix.pattern_values/1`).
  A revoked indicator expires its reports at once. Cyber-observables become reports with the
  source's confidence. Other objects, and patterns that stix cannot parse yet, are kept as they
  came and counted as skipped.

  The cursor is `Deniro.cursor/1` of each page, saved with that page's objects, so a failed fetch
  resumes from the last page saved. Objects added at the instant of the cursor come again;
  storing them twice changes nothing.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Sources.{Connector, HTTP, RefusedError, Source}

  @max_page 16 * 1024 * 1024
  @page_limit 1_000
  @no_next "no_next"

  @impl true
  def kind, do: "TAXII 2.1"

  @impl true
  def default_interval, do: 60

  @impl true
  def config_schema do
    [
      %{key: "url", label: "API root or discovery URL", secret: false},
      %{key: "collection_id", label: "Collection id", secret: false},
      %{key: "auth", label: "Authentication: none, basic, bearer or header", secret: false},
      %{key: "username", label: "User name, for basic", secret: false},
      %{key: "header", label: "Header name, for header", secret: false},
      %{key: "secret", label: "Password, token or header value", secret: true}
    ]
  end

  @impl true
  def terms_url, do: nil

  @impl true
  def fetch(%Source{config: %{"collection_id" => collection} = config} = source, cursor, _now) do
    with {:ok, client} <- client(config, source.secrets) do
      pages =
        Deniro.stream_objects(client, collection,
          added_after: added_after(cursor),
          limit: @page_limit
        )

      {:ok, items(pages, cursor)}
    end
  end

  def fetch(%Source{}, _cursor, _now), do: {:error, {:taxii, "no collection id is set"}}

  @doc "Lists the collections of a source's API root, to test its settings."
  @spec collections(Source.t()) :: {:ok, [Deniro.Collection.t()]} | {:error, Connector.reason()}
  def collections(%Source{config: config, secrets: secrets}) do
    with {:ok, client} <- client(config, secrets) do
      case Deniro.list_collections(client) do
        {:ok, collections} -> {:ok, collections}
        {:error, error} -> {:error, reason(error)}
      end
    end
  end

  @doc "The reason a request of deniro failed, as a `t:Busybody.Sources.Connector.reason/0`."
  @spec reason(Deniro.Error.t()) :: Connector.reason()
  def reason(%Deniro.Error{cause: %RefusedError{reason: reason}}), do: reason
  def reason(%Deniro.Error{status: 401}), do: {:taxii, "the server refused the credentials (401)"}

  def reason(%Deniro.Error{status: status, retry_after: wait}) when status in [429, 503],
    do: {:rate_limited, if(is_integer(wait) and wait > 0, do: div(wait + 999, 1000))}

  def reason(%Deniro.Error{} = error), do: {:taxii, Exception.message(error)}

  @doc "Whether the server's pages lacked `next` in the last fetch, so some may be skipped."
  @spec no_next?(Connector.cursor()) :: boolean()
  def no_next?(cursor), do: match?(%{@no_next => true}, cursor)

  defp client(config, secrets) do
    with {:ok, auth} <- auth(config, secrets || %{}) do
      {url, api_root} = split(config["url"] || "")

      client =
        Deniro.Client.new(
          url: url,
          api_root: api_root,
          auth: auth,
          decoder: &decode/1,
          max_body_size: @max_page,
          # As for every feed, the scheduler decides when to try again.
          req_options: [retry: false, plugins: [&HTTP.attach/1]] ++ HTTP.req_options()
        )

      if api_root, do: {:ok, client}, else: default_api_root(client)
    end
  rescue
    # deniro checks its options, the URL and the credentials when it builds a client.
    error in ArgumentError -> {:error, {:taxii, Exception.message(error)}}
  end

  # A URL whose path ends in /taxii2/, or has none, is a server's discovery.
  defp split(url) do
    uri = URI.parse(url)
    path = uri.path || "/"

    if path == "/" or String.ends_with?(path, ["/taxii2", "/taxii2/"]),
      do: {url, nil},
      else: {URI.to_string(%{uri | path: nil, query: nil}), path}
  end

  defp default_api_root(client) do
    case Deniro.discover(client) do
      {:ok, %{default: default}} when is_binary(default) ->
        {:ok, Deniro.Client.put_api_root(client, default)}

      {:ok, _discovery} ->
        {:error, {:taxii, "the server names no default API root"}}

      {:error, error} ->
        {:error, reason(error)}
    end
  end

  defp auth(%{"auth" => "basic", "username" => user}, %{"secret" => secret})
       when is_binary(secret),
       do: {:ok, {:basic, user, secret}}

  defp auth(%{"auth" => "bearer"}, %{"secret" => secret}) when is_binary(secret),
    do: {:ok, {:bearer, secret}}

  defp auth(%{"auth" => "header", "header" => name}, %{"secret" => secret})
       when is_binary(secret),
       do: {:ok, {:header, name, secret}}

  defp auth(%{"auth" => kind}, _secrets) when kind in ["basic", "bearer", "header"],
    do: {:error, :missing_key}

  defp auth(_config, _secrets), do: {:ok, nil}

  defp decode(map) do
    with {:ok, object} <- Stix.V21.decode(map, []), do: {:ok, %{object: object, raw: map}}
  end

  defp added_after(%{"added_after" => added_after}) do
    {:ok, added_after, 0} = DateTime.from_iso8601(added_after)
    added_after
  end

  defp added_after(_cursor), do: nil

  defp items(pages, cursor),
    do: Stream.transform(pages, Map.put(cursor || %{}, @no_next, false), &page/2)

  defp page(page, cursor) do
    records = for object <- page.objects, do: {:record, object}

    rejected =
      for {_index, object, error} <- page.errors,
          do: {:rejected, error_text(error), stix_type(object)}

    cursor =
      cursor
      |> put_added_after(Deniro.cursor(page))
      |> Map.update!(@no_next, &(&1 or (page.more and is_nil(page.next))))

    {records ++ rejected ++ [{:cursor, cursor}], cursor}
  end

  defp put_added_after(cursor, nil), do: cursor
  defp put_added_after(cursor, at), do: Map.put(cursor, "added_after", DateTime.to_iso8601(at))

  # Reasons read after "N records", in the log and on the Sources page.
  defp error_text(%Stix.Error{} = error), do: "that stix rejects: " <> Exception.message(error)
  defp error_text(other), do: "that do not decode: " <> inspect(other)

  defp stix_type(%{"type" => type}) when is_binary(type), do: type
  defp stix_type(_object), do: nil

  @impl true
  def to_reports(%{object: %Stix.V21.Indicator{pattern_type: "stix"} = indicator, raw: raw}) do
    case Stix.Pattern.parse(indicator.pattern) do
      {:ok, pattern} ->
        pattern |> Busybody.Stix.pattern_values() |> reports(indicator, raw)

      {:error, %Stix.Error{reason: {:unsupported, :until_1_0}}} ->
        {:skip, "the pattern needs more than stix parses yet", raw}

      {:error, error} ->
        {:error, "with a pattern stix rejects: " <> Exception.message(error)}
    end
  end

  def to_reports(%{object: %Stix.V21.Indicator{} = indicator, raw: raw}),
    do: {:skip, "the pattern is #{indicator.pattern_type}, not STIX", raw}

  def to_reports(%{object: object, raw: raw}) do
    case Busybody.Stix.values(object) do
      [] -> {:skip, "busybody does not map #{raw["type"]} objects", raw}
      values -> reports(for({type, value} <- values, do: {type, value, false}), object, raw)
    end
  end

  defp reports([], _object, raw),
    do: {:skip, "the pattern compares no value busybody stores", raw}

  defp reports(values, object, raw) do
    common =
      %{
        raw: raw,
        tlp: Busybody.Stix.tlp(Map.get(object, :object_marking_refs)),
        confidence: Map.get(object, :confidence),
        labels: Map.get(object, :labels),
        description: Map.get(object, :description) || Map.get(object, :name),
        first_seen: time(Map.get(object, :valid_from)),
        last_seen: latest([Map.get(object, :modified), Map.get(object, :valid_from)]),
        expires_at: time(Map.get(object, :valid_until)),
        revoked: Map.get(object, :revoked),
        # The hashes of one file object are one sample.
        sample: if(match?(%Stix.V21.File{}, object), do: object.id)
      }
      |> Map.reject(fn {_key, value} -> is_nil(value) end)

    {:ok,
     for {type, value, partial} <- values do
       Map.merge(common, %{type: type, value: value, partial: partial})
     end}
  end

  defp latest(timestamps) do
    case for(timestamp <- timestamps, timestamp != nil, do: time(timestamp)) do
      [] -> nil
      times -> Enum.max(times, DateTime)
    end
  end

  defp time(nil), do: nil
  # Stored with microseconds, however many digits the object had.
  defp time(%Stix.Timestamp{} = timestamp) do
    %{microsecond: {microsecond, _digits}} = time = Stix.Timestamp.to_datetime(timestamp)
    %{time | microsecond: {microsecond, 6}}
  end
end
