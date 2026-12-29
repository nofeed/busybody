defmodule Busybody.Generators do
  @moduledoc """
  StreamData generators for the property tests of busybody's safety rules.

  Values are built from their structure (address tuples, labels, bytes), not from regular
  expressions. Times are relative to a `now` that the test passes in; nothing reads the clock.
  """

  use ExUnitProperties

  import Bitwise

  alias Busybody.Intel.{Normalise, TLP}

  @runs %{pure: 100, db: 25, feed: 10}

  @doc "How many runs a property of the tier makes, times `PROPERTY_RUNS` (1 unless set)."
  def runs(tier),
    do: Map.fetch!(@runs, tier) * String.to_integer(System.get_env("PROPERTY_RUNS", "1"))

  # Special-purpose address space (RFC 6890 and its updates), written out here rather than read
  # from the classifier, so that the tests check it. Each class is a tag of `Normalise`.
  @ipv4 %{
    private: [{{10, 0, 0, 0}, 8}, {{172, 16, 0, 0}, 12}, {{192, 168, 0, 0}, 16}],
    loopback: [{{127, 0, 0, 0}, 8}],
    link_local: [{{169, 254, 0, 0}, 16}],
    documentation: [{{192, 0, 2, 0}, 24}, {{198, 51, 100, 0}, 24}, {{203, 0, 113, 0}, 24}],
    multicast: [{{224, 0, 0, 0}, 4}],
    reserved: [
      {{0, 0, 0, 0}, 8},
      {{100, 64, 0, 0}, 10},
      {{192, 0, 0, 0}, 24},
      {{192, 88, 99, 0}, 24},
      {{198, 18, 0, 0}, 15},
      {{240, 0, 0, 0}, 4}
    ]
  }

  @ipv6 %{
    private: [{{0xFC00, 0, 0, 0, 0, 0, 0, 0}, 7}],
    loopback: [{{0, 0, 0, 0, 0, 0, 0, 1}, 128}],
    link_local: [{{0xFE80, 0, 0, 0, 0, 0, 0, 0}, 10}],
    documentation: [{{0x2001, 0xDB8, 0, 0, 0, 0, 0, 0}, 32}, {{0x3FFF, 0, 0, 0, 0, 0, 0, 0}, 20}],
    multicast: [{{0xFF00, 0, 0, 0, 0, 0, 0, 0}, 8}],
    # Outside 2000::/3 nothing is global unicast.
    reserved: [
      {{0, 0, 0, 0, 0, 0, 0, 0}, 128},
      {{0x100, 0, 0, 0, 0, 0, 0, 0}, 64},
      {{0x2001, 2, 0, 0, 0, 0, 0, 0}, 48},
      {{0x4000, 0, 0, 0, 0, 0, 0, 0}, 2}
    ]
  }

  @classes [:public | Map.keys(@ipv4)]

  @doc "The classes of address: `:public` and the tags of `Busybody.Intel.Normalise`."
  def classes, do: @classes

  @doc "An IPv4 address `{a, b, c, d}` of the class, or of any class with `:any`."
  def ipv4_tuple(:any), do: @classes |> Enum.map(&ipv4_tuple/1) |> one_of()

  # Random bytes: `integer/1` stays near the start of its range while the size is small.
  def ipv4_tuple(:public) do
    binary(length: 4)
    |> map(&List.to_tuple(:binary.bin_to_list(&1)))
    |> filter(&(ip_class(&1) == :public), 100)
  end

  def ipv4_tuple(class), do: @ipv4 |> Map.fetch!(class) |> member_of() |> bind(&inside(&1, 32))

  @doc "An IPv6 address as eight 16-bit words, of the class, `:any` or `:ipv4_mapped`."
  def ipv6_tuple(:any), do: [:ipv4_mapped | @classes] |> Enum.map(&ipv6_tuple/1) |> one_of()

  def ipv6_tuple(:ipv4_mapped) do
    map(ipv4_tuple(:any), fn {a, b, c, d} ->
      {0, 0, 0, 0, 0, 0xFFFF, a <<< 8 ||| b, c <<< 8 ||| d}
    end)
  end

  def ipv6_tuple(:public) do
    binary(length: 16)
    |> map(fn <<_::3, bits::125>> -> to_tuple(bsl(1, 125) ||| bits, 128) end)
    |> filter(&(ip_class(&1) == :public), 100)
  end

  def ipv6_tuple(class), do: @ipv6 |> Map.fetch!(class) |> member_of() |> bind(&inside(&1, 128))

  @doc "The class of an address, from the tables above."
  def ip_class(ip) do
    {size, table} = if tuple_size(ip) == 4, do: {32, @ipv4}, else: {128, @ipv6}

    Enum.find_value(table, :public, fn {class, networks} ->
      if Enum.any?(networks, &covers?(&1, {ip, size})), do: class
    end)
  end

  @doc "Whether two networks `{address, prefix}` of one family share an address."
  def covers?({a, a_prefix}, {b, b_prefix}) when tuple_size(a) == tuple_size(b) do
    size = min(a_prefix, b_prefix)
    mask(a, size) == mask(b, size)
  end

  def covers?(_a, _b), do: false

  defp inside({network, prefix}, size) do
    host = size - prefix

    map(integer(0..(bsl(1, host) - 1)), fn bits ->
      to_tuple(to_integer(network) ||| bits, size)
    end)
  end

  @doc "Many spellings of one address: case, leading zeros, any `::`, an IPv4 tail."
  def ip_text({_, _, _, _} = ip), do: constant(ip |> :inet.ntoa() |> List.to_string())

  def ip_text({_, _, _, _, _, _, _, _} = ip) do
    words = Tuple.to_list(ip)

    gen all tail? <- boolean(),
            head = if(tail?, do: Enum.take(words, 6), else: words),
            run <- member_of([nil | zero_runs(head)]),
            styles <- list_of(tuple({integer(0..3), boolean()}), length: length(head)) do
      groups = Enum.zip_with(head, styles, &hex_word/2)
      tail = if tail?, do: words |> Enum.drop(6) |> ipv4_tail()
      join_groups(groups, run, tail)
    end
  end

  defp zero_runs(words) do
    count = length(words)

    for start <- 0..(count - 1),
        length <- 1..(count - start),
        words |> Enum.slice(start, length) |> Enum.all?(&(&1 == 0)),
        do: {start, length}
  end

  defp hex_word(word, {zeros, upper?}) do
    text = Integer.to_string(word, 16)
    text = String.pad_leading(text, min(4, byte_size(text) + zeros), "0")
    if upper?, do: text, else: String.downcase(text)
  end

  defp ipv4_tail([high, low]),
    do: Enum.join([high >>> 8, high &&& 255, low >>> 8, low &&& 255], ".")

  defp join_groups(groups, nil, nil), do: Enum.join(groups, ":")
  defp join_groups(groups, nil, tail), do: Enum.join(groups ++ [tail], ":")

  defp join_groups(groups, {start, length}, tail) do
    left = groups |> Enum.take(start) |> Enum.join(":")
    right = Enum.drop(groups, start + length) ++ List.wrap(tail)
    left <> "::" <> Enum.join(right, ":")
  end

  @doc "A network `{address, prefix}` with the host bits zero."
  def cidr(:ipv4, prefixes), do: tuple({ipv4_tuple(:any), integer(prefixes)}) |> map(&zero_host/1)
  def cidr(:ipv6, prefixes), do: tuple({ipv6_tuple(:any), integer(prefixes)}) |> map(&zero_host/1)

  @doc "A network as text, `address/prefix`."
  def cidr_text({ip, prefix}), do: "#{:inet.ntoa(ip)}/#{prefix}"

  @doc "A network `{address, prefix}` that covers the address."
  def cidr_containing(ip, prefixes), do: map(integer(prefixes), &zero_host({ip, &1}))

  @doc "The network `{address, prefix}` with the host bits of the address zero."
  def zero_host({ip, prefix}), do: {mask(ip, prefix), prefix}

  defp mask(ip, prefix) do
    size = if tuple_size(ip) == 4, do: 32, else: 128
    host = size - prefix
    ip |> to_integer() |> bsr(host) |> bsl(host) |> to_tuple(size)
  end

  defp to_integer(ip) do
    word = if tuple_size(ip) == 4, do: 8, else: 16
    ip |> Tuple.to_list() |> Enum.reduce(0, &(bsl(&2, word) ||| &1))
  end

  defp to_tuple(int, 32), do: List.to_tuple(for <<(byte <- <<int::32>>)>>, do: byte)
  defp to_tuple(int, 128), do: List.to_tuple(for <<(word::16 <- <<int::128>>)>>, do: word)

  @alnum Enum.concat([?a..?z, ?A..?Z, ?0..?9])
  @tlds ~w(com net org io de uk info xyz)

  @doc "A DNS label: letters, digits and hyphens, 1 to 63 of them, no hyphen at either end."
  def domain_label do
    one_of([
      string(@alnum, length: 1),
      gen all first <- member_of(@alnum),
              middle <- string([?- | @alnum], max_length: 61),
              last <- member_of(@alnum) do
        <<first>> <> middle <> <<last>>
      end
    ])
  end

  @doc """
  A domain of 2 to 5 labels in mixed case, ending in a top-level domain from a fixed list. With
  `trailing_dot: :maybe`, it sometimes ends with a dot.
  """
  def domain(opts \\ []) do
    gen all labels <- list_of(domain_label(), min_length: 1, max_length: 4),
            tld <- member_of(@tlds),
            dot <- trailing_dot(Keyword.get(opts, :trailing_dot, false)),
            name = Enum.join(labels ++ [tld], "."),
            byte_size(name) <= 253,
            name <- mixed_case(name) do
      name <> dot
    end
  end

  defp trailing_dot(true), do: constant(".")
  defp trailing_dot(false), do: constant("")
  defp trailing_dot(:maybe), do: member_of(["", "."])

  @doc "`x.y.<domain>`, with random labels."
  def subdomain_of(domain) do
    gen all labels <- list_of(domain_label(), min_length: 1, max_length: 2),
            name = Enum.join(labels ++ [domain], "."),
            byte_size(name) <= 253 do
      name
    end
  end

  @doc "Each letter in upper or lower case."
  def mixed_case(text) do
    chars = String.graphemes(text)

    gen all upper <- list_of(boolean(), length: length(chars)) do
      Enum.zip_with(chars, upper, fn char, up? -> if up?, do: String.upcase(char), else: char end)
      |> Enum.join()
    end
  end

  @path_chars Enum.concat(@alnum, ~c"-._~!$&'()*+,;=:@")

  @doc """
  `scheme://host[:port]/path?query#fragment`, with a mixed-case scheme, odd but legal paths and
  percent-encoding. `extra` adds characters to the path.
  """
  def url(host, extra \\ []) do
    gen all scheme <- member_of(~w(http https ftp)),
            scheme <- mixed_case(scheme),
            host <- host,
            port <- one_of([constant(""), map(integer(1..65_535), &":#{&1}")]),
            path <- list_of(path_part(extra), max_length: 4),
            query <- optional_part("?", extra),
            fragment <- optional_part("#", extra) do
      "#{scheme}://#{host}#{port}#{Enum.map_join(path, &("/" <> &1))}#{query}#{fragment}"
    end
  end

  defp path_part(extra) do
    one_of([string(@path_chars ++ extra, length: 1), percent()])
    |> list_of(max_length: 12)
    |> map(&Enum.join/1)
  end

  defp optional_part(mark, extra),
    do: one_of([constant(""), map(path_part(extra), &(mark <> &1))])

  defp percent, do: map(integer(0..255), &("%" <> Base.encode16(<<&1>>)))

  @doc "A host for a URL: a domain, an IPv4 address or a bracketed IPv6 address."
  def url_host do
    one_of([
      domain(),
      ipv4_tuple(:any) |> bind(&ip_text/1),
      ipv6_tuple(:any) |> bind(&ip_text/1) |> map(&"[#{&1}]")
    ])
  end

  @doc "`local@domain`, with a local part of dot-separated atoms."
  def email(domain) do
    gen all atoms <-
              list_of(string(@alnum ++ ~c"+-_", min_length: 1, max_length: 10),
                min_length: 1,
                max_length: 4
              ),
            local = Enum.join(atoms, "."),
            byte_size(local) <= 64,
            domain <- domain do
      local <> "@" <> domain
    end
  end

  @hash_bytes %{md5: 16, sha1: 20, sha256: 32, sha512: 64}
  @crypto %{md5: :md5, sha1: :sha, sha256: :sha256, sha512: :sha512}

  @doc "A hash of the algorithm in hex, in mixed case."
  def hex_hash(algo) do
    @hash_bytes
    |> Map.fetch!(algo)
    |> then(&binary(length: &1))
    |> bind(&mixed_case(Base.encode16(&1)))
  end

  @doc "One sample's siblings: the four hashes of random bytes, in lower-case hex."
  def hash_sample do
    map(binary(min_length: 1, max_length: 64), fn bytes ->
      Map.new(@hash_bytes, fn {algo, _size} ->
        {algo, :crypto.hash(@crypto[algo], bytes) |> Base.encode16(case: :lower)}
      end)
    end)
  end

  @doc "`{type, raw_text}` for a type of `Busybody.Intel.Normalise`."
  def observable(:ipv4), do: ipv4_tuple(:any) |> bind(&ip_text/1) |> map(&{:ipv4, &1})
  def observable(:ipv6), do: ipv6_tuple(:any) |> bind(&ip_text/1) |> map(&{:ipv6, &1})
  def observable(:ipv4_cidr), do: raw_cidr(ipv4_tuple(:any), 0..32) |> map(&{:ipv4_cidr, &1})
  def observable(:ipv6_cidr), do: raw_cidr(ipv6_tuple(:any), 0..128) |> map(&{:ipv6_cidr, &1})
  def observable(:domain), do: domain(trailing_dot: :maybe) |> map(&{:domain, &1})
  def observable(:url), do: url(url_host()) |> map(&{:url, &1})
  def observable(:email), do: email(domain()) |> map(&{:email, &1})
  def observable(algo), do: algo |> hex_hash() |> map(&{algo, &1})

  @doc "`{type, raw_text}` of any type."
  def observable, do: Normalise.types() |> Enum.map(&observable/1) |> one_of()

  # The host bits are random: normalising sets them to zero.
  defp raw_cidr(addresses, prefixes) do
    gen all ip <- addresses, text <- ip_text(ip), prefix <- integer(prefixes) do
      "#{text}/#{prefix}"
    end
  end

  # Spellings that defang undoes.
  @spellings %{
    "." => ["[.]", "(.)", "{.}", "[dot]", "(dot)"],
    "@" => ["[@]", "(@)", "[at]", "(at)"],
    ":" => ["[:]"],
    "://" => ["[://]"]
  }

  @doc "The same indicator, with some of its dots, at signs, colons and scheme defanged."
  def defanged(raw) do
    [scheme | rest] = Regex.split(~r{(://|[.@:])}, raw, include_captures: true)

    gen all scheme <- spell_scheme(scheme, rest),
            rest <- fixed_list(Enum.map(rest, &spell/1)) do
      Enum.join([scheme | rest])
    end
  end

  defp spell_scheme(scheme, ["://" | _]) do
    case String.downcase(scheme) do
      "http" <> s -> member_of([scheme, "hxxp" <> s, "hXXp" <> s])
      "ftp" -> member_of([scheme, "fxp"])
      _other -> constant(scheme)
    end
  end

  defp spell_scheme(scheme, _rest), do: constant(scheme)

  defp spell(part) when is_map_key(@spellings, part), do: member_of([part | @spellings[part]])
  defp spell(part), do: constant(part)

  @noise ["the", "and", "über", "日本語", "—", "!", ";", "(", "…", "→", "🙂", "ok?"]
  # Without a bare comma, which can be part of the URL before it.
  @separators [" ", "\n", "\t", ", ", "\r\n", "  "]

  @doc """
  A paste of the raw texts, some defanged, between noise words, punctuation and Unicode, all
  set apart by the separators that the extractor splits on.
  """
  def paste(raws) do
    gen all raws <- fixed_list(Enum.map(raws, &one_of([constant(&1), defanged(&1)]))),
            noise <- list_of(member_of(@noise), max_length: 2 * length(raws) + 2),
            words <- shuffle(raws ++ noise),
            separators <- list_of(member_of(@separators), length: length(words) + 1) do
      Enum.zip_with(separators, words ++ [""], &(&1 <> &2)) |> Enum.join()
    end
  end

  @doc "A provider of feeds, or none."
  def provider, do: member_of(["abuse.ch", "Spamhaus", "CIRCL", "Proofpoint", nil])

  @doc "A source's name, provider and default confidence."
  def source(provider) do
    gen all n <- integer(1..30), confidence <- integer(0..100) do
      %{name: "source-#{n}", provider: provider, confidence: confidence}
    end
  end

  @labels ["botnet", "c2", "phishing", "Malware", "scanner"]

  @doc """
  What a source reports, relative to `now` (required): confidence, first and last seen, expiry,
  TLP and labels. `:source` gives the source's generator.
  """
  def report(opts) do
    now = Keyword.fetch!(opts, :now)

    gen all source <- Keyword.get_lazy(opts, :source, fn -> bind(provider(), &source/1) end),
            confidence <- integer(0..100),
            seen_ago <- integer((-30 * 86_400)..(400 * 86_400)),
            life <- integer(1..(400 * 86_400)),
            earlier <- integer(0..(100 * 86_400)),
            tlp <- member_of(TLP.levels()),
            labels <- list_of(member_of(@labels), max_length: 3) do
      last_seen = DateTime.add(now, -seen_ago)

      %{
        source: source.name,
        provider: source.provider,
        confidence: confidence,
        first_seen: DateTime.add(last_seen, -earlier),
        last_seen: last_seen,
        expires_at: DateTime.add(last_seen, life),
        tlp: tlp,
        labels: labels
      }
    end
  end

  @doc "0 to 8 reports on one observable, one per source, relative to `now`."
  def reports(now), do: uniq_list_of(report(now: now), uniq_fun: & &1.source, max_length: 8)

  @doc """
  An entry of the never-block list: `{type, raw_value, preset?}`. Public addresses and networks,
  domains that a person adds, and domains that ship with busybody, such as URL-hosting platforms.
  """
  def never_block_entry do
    one_of([
      map(ipv4_tuple(:public), &{:ipv4, ip_text!(&1), false}),
      map(ipv6_tuple(:public), &{:ipv6, ip_text!(&1), false}),
      map(
        bind(ipv4_tuple(:public), &cidr_containing(&1, 16..32)),
        &{:ipv4_cidr, cidr_text(&1), false}
      ),
      map(
        bind(ipv6_tuple(:public), &cidr_containing(&1, 32..128)),
        &{:ipv6_cidr, cidr_text(&1), false}
      ),
      map(domain(), &{:domain, String.downcase(&1), false}),
      map(domain(), &{:domain, String.downcase(&1), true})
    ])
  end

  defp ip_text!(ip), do: ip |> :inet.ntoa() |> List.to_string()

  @doc """
  `{never_block, candidates}`: a never-block list, and what sources could try to put on a
  blocklist. Most candidates are built from the never-block entries, so collisions are common.
  """
  def feed_case do
    gen all never_block <- list_of(never_block_entry(), min_length: 1, max_length: 6),
            candidates <- list_of(feed_candidate(never_block), min_length: 1, max_length: 30) do
      {never_block, candidates}
    end
  end

  @doc "`{type, raw_text}` that a source could report, often near an entry of `never_block`."
  def feed_candidate(never_block) do
    frequency([
      {3, never_block |> member_of() |> bind(&near/1)},
      {1, observable()},
      {1, map(bind(ipv4_tuple(:any), &cidr_containing(&1, 0..32)), &{:ipv4_cidr, cidr_text(&1)})}
    ])
  end

  defp near({type, value, _preset}) when type in [:ipv4, :ipv6] do
    {:ok, ip} = :inet.parse_strict_address(String.to_charlist(value))
    {cidr_type, size} = if type == :ipv4, do: {:ipv4_cidr, 32}, else: {:ipv6_cidr, 128}

    one_of([
      constant({type, value}),
      map(cidr_containing(ip, 0..size), &{cidr_type, cidr_text(&1)})
    ])
  end

  defp near({type, value, _preset}) when type in [:ipv4_cidr, :ipv6_cidr] do
    [address, prefix] = String.split(value, "/")
    {:ok, ip} = :inet.parse_strict_address(String.to_charlist(address))
    {ip_type, size} = if type == :ipv4_cidr, do: {:ipv4, 32}, else: {:ipv6, 128}
    inner = inside({ip, String.to_integer(prefix)}, size)

    one_of([
      map(inner, &{ip_type, ip_text!(&1)}),
      map(bind(inner, &cidr_containing(&1, 0..size)), &{type, cidr_text(&1)})
    ])
  end

  defp near({:domain, domain, _preset}) do
    one_of([
      constant({:domain, domain}),
      constant({:domain, "not" <> domain}),
      map(subdomain_of(domain), &{:domain, &1}),
      map(url(constant(domain)), &{:url, &1}),
      map(email(constant(domain)), &{:email, &1})
    ])
  end

  @doc "Plaintext for the key ring: 0 to 4096 bytes."
  def plaintext, do: binary(max_length: 4096)

  @doc "Additional authenticated data: 0 to 4096 bytes."
  def aad, do: binary(max_length: 4096)

  @doc """
  The ciphertext changed in one way: a bit flipped, cut short, made longer, another key id, another
  IV, or another tag. Ciphertexts are `<<version, id_size, id, iv::12, tag::16, data>>`.
  """
  def tamper(
        <<version, size, id::binary-size(size), iv::binary-12, tag::binary-16, data::binary>> =
          ciphertext
      ) do
    one_of([
      flip_bit(ciphertext),
      map(integer(0..(byte_size(ciphertext) - 1)), &binary_part(ciphertext, 0, &1)),
      map(binary(min_length: 1, max_length: 32), &(ciphertext <> &1)),
      map(
        other(string(:alphanumeric, min_length: 1, max_length: 20), id),
        &<<version, byte_size(&1), &1::binary, iv::binary, tag::binary, data::binary>>
      ),
      map(
        other(binary(length: 12), iv),
        &<<version, size, id::binary, &1::binary, tag::binary, data::binary>>
      ),
      map(
        other(binary(length: 16), tag),
        &<<version, size, id::binary, iv::binary, &1::binary, data::binary>>
      )
    ])
  end

  defp flip_bit(binary) do
    map(integer(0..(bit_size(binary) - 1)), fn at ->
      <<before::bitstring-size(^at), bit::1, rest::bitstring>> = binary
      <<before::bitstring, 1 - bit::1, rest::bitstring>>
    end)
  end

  defp other(generator, value), do: filter(generator, &(&1 != value))
end
