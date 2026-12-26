defmodule Busybody.Sources.Connectors.Taxii do
  @moduledoc """
  A collection of a TAXII 2.1 server, read with deniro and decoded with stix.

  The URL is that of an API root, or of the server's discovery, which `Deniro.open/2` resolves to
  an API root. `test_connection/1` gives it, to be stored in the config as `"api_root"`, so a
  fetch neither asks for it again nor follows a server that later changes its default. Every
  request goes through `Busybody.Sources.HTTP.attach/1`.

  Indicators whose pattern stix can parse become reports on the values they compare, partial
  where the pattern ANDs a value with another condition (see `Busybody.Stix.pattern_values/1`).
  A revoked indicator expires its reports at once. Cyber-observables become reports with the
  source's confidence. Every object is kept as it came. Other objects, and patterns that stix cannot
  parse yet, are counted as skipped.

  The cursor is `Deniro.cursor/1` of each page, saved with that page's objects, so a failed fetch
  resumes from the last page saved. Objects added at the instant of the cursor come again;
  storing them twice changes nothing.
  """

  @behaviour Busybody.Sources.Connector

  alias Busybody.Sources.{Connector, HTTP, RefusedError, Source, SourceObject}

  @max_page 16 * 1024 * 1024
  @page_limit 1_000

  @impl true
  def kind, do: "TAXII 2.1"

  @impl true
  def default_interval, do: 60

  @impl true
  def config_schema do
    [
      %{key: "url", label: "API root or discovery URL", secret: false},
      %{key: "collection_id", label: "Collection id", secret: false},
      %{
        key: "auth",
        label: "Authentication",
        secret: false,
        options: ["none", "basic", "bearer", "header"]
      },
      %{key: "username", label: "User name, for basic", secret: false},
      %{key: "header", label: "Header name, for header", secret: false},
      %{key: "secret", label: "Password, token or header value", secret: true},
      # A page must stay under the 16 MB that busybody reads of one reply.
      %{
        key: "page_limit",
        label: "Objects per page (1–5000, default 1000)",
        secret: false,
        integer: 1..5_000
      }
    ]
  end

  @impl true
  def terms, do: nil

  @impl true
  def fetch(%Source{config: %{"collection_id" => collection} = config} = source, cursor, _now) do
    with {:ok, client} <- client(config, source.secrets) do
      pages =
        Deniro.stream_objects(client, collection,
          added_after: cursor["added_after"],
          limit: page_limit(config)
        )

      {:ok, items(pages, cursor)}
    end
  end

  def fetch(%Source{}, _cursor, _now), do: {:error, {:taxii, "no collection id is set"}}

  @doc "How many objects a source asks for in one page."
  @spec page_limit(map()) :: pos_integer()
  def page_limit(config), do: config["page_limit"] || @page_limit

  @typedoc """
  Why a connection test failed: a reason, or a server that names no default API root but lists
  some, or whose default is on another host. The URLs come from the server, unchecked.
  """
  @type test_error ::
          Connector.reason()
          | {:choose_api_root, [String.t()]}
          | {:api_root_elsewhere, String.t()}

  @doc "Opens a source's URL and lists the collections of its API root, to test its settings."
  @spec test_connection(Source.t()) ::
          {:ok, %{api_root: String.t(), collections: [Deniro.Collection.t()]}}
          | {:error, test_error()}
  def test_connection(%Source{config: config, secrets: secrets}) do
    with {:ok, client} <- open(config, secrets) do
      case Deniro.list_collections(client) do
        {:ok, collections} -> {:ok, %{api_root: client.api_root, collections: collections}}
        {:error, error} -> {:error, reason(error)}
      end
    end
  end

  @doc "The reason a request of deniro failed, as a `t:Busybody.Sources.Connector.reason/0`."
  @spec reason(Deniro.Error.t()) :: Connector.reason()
  def reason(%Deniro.Error{cause: %RefusedError{reason: reason}}), do: reason

  def reason(%Deniro.Error{reason: reason, status: status})
      when reason in [:unauthorized, :forbidden],
      do: {:taxii, "the server refused the credentials (#{status})"}

  def reason(%Deniro.Error{reason: reason, status: status, retry_after: wait})
      when reason == :rate_limited or (reason == :server_error and status == 503),
      do: {:rate_limited, if(is_integer(wait) and wait > 0, do: div(wait + 999, 1000))}

  def reason(%Deniro.Error{reason: :pagination_loop, cause: {:same_instant, date}}),
    do:
      {:taxii,
       "more objects share one added date (#{DateTime.to_iso8601(date)}) than fit in a page. " <>
         "Raise this source's page limit."}

  def reason(%Deniro.Error{} = error), do: {:taxii, Exception.message(error)}

  # A stored API root was found by `open/2` for this URL, so no request is needed.
  defp client(%{"api_root" => api_root} = config, secrets) when is_binary(api_root) do
    build(
      config,
      secrets,
      &{:ok, Deniro.Client.new([url: config["url"], api_root: api_root] ++ &1)}
    )
  end

  defp client(config, secrets) do
    case open(config, secrets) do
      {:error, {:choose_api_root, _urls}} ->
        {:error,
         {:taxii, "the server names no default API root: test the connection to pick one"}}

      {:error, {:api_root_elsewhere, _url}} ->
        {:error,
         {:taxii, "the server's default API root is on another host: test the connection"}}

      result ->
        result
    end
  end

  defp open(config, secrets) do
    build(config, secrets, fn options ->
      case Deniro.open(config["url"] || "", options) do
        {:ok, client} -> {:ok, client}
        {:error, error} -> {:error, open_reason(error)}
      end
    end)
  end

  defp build(config, secrets, new) do
    with {:ok, options} <- options(config, secrets), do: new.(options)
  rescue
    # deniro refuses a URL that is not HTTPS, or has credentials, a query or a fragment.
    error in ArgumentError -> {:error, {:taxii, Exception.message(error)}}
  end

  defp options(config, secrets) do
    with {:ok, auth} <- auth(config, secrets || %{}) do
      {:ok,
       [
         auth: auth,
         decoder: &Deniro.Decoder.Stix.with_raw/1,
         max_body_size: @max_page,
         # As for every feed, the scheduler decides when to try again.
         req_options: [retry: false, plugins: [&HTTP.attach/1]] ++ HTTP.req_options()
       ]}
    end
  end

  defp open_reason(%Deniro.Error{reason: :no_default_api_root, cause: %{api_roots: urls}}),
    do: {:choose_api_root, urls}

  defp open_reason(%Deniro.Error{reason: :api_root_elsewhere, cause: %{api_root: url}}),
    do: {:api_root_elsewhere, url}

  defp open_reason(%Deniro.Error{reason: :invalid_api_root}),
    do: {:taxii, "the server's default API root can't be used: paste an API root URL instead"}

  defp open_reason(%Deniro.Error{reason: reason})
       when reason in [:not_taxii_endpoint, :unexpected_media_type, :not_found],
       do:
         {:taxii,
          "this URL isn't a TAXII 2.1 server: paste the discovery URL (often ending in /taxii2/) " <>
            "or an API root URL"}

  defp open_reason(%Deniro.Error{reason: :unsupported_taxii_version, cause: versions}),
    do:
      {:taxii,
       "this server speaks #{versions |> inspect() |> String.slice(0, 200)}, not TAXII 2.1"}

  defp open_reason(error), do: reason(error)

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

  defp items(pages, cursor), do: Stream.transform(pages, cursor || %{}, &page/2)

  defp page(page, cursor) do
    records = for object <- page.objects, do: {:record, object}

    rejected =
      for {_index, object, error} <- page.errors,
          do: {:rejected, error_text(error), stix_type(object)}

    cursor = put_added_after(cursor, Deniro.cursor(page))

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
        raw: SourceObject.reference(raw),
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
     end, raw}
  end

  defp latest(timestamps) do
    case for(timestamp <- timestamps, timestamp != nil, do: time(timestamp)) do
      [] -> nil
      times -> Enum.max(times, DateTime)
    end
  end

  defp time(nil), do: nil

  defp time(%Stix.Timestamp{} = timestamp),
    do: Stix.Timestamp.to_datetime(timestamp, precision: :microsecond)
end
