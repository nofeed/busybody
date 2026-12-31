# `check-medallion` runs the tests that need a container.
ExUnit.start(exclude: [:medallion], assert_receive_timeout: 5_000)
Mimic.copy(Busybody.Attempts)
Mimic.copy(Busybody.Blocklists)
Mimic.copy(Busybody.Extractor)
Mimic.copy(Busybody.Extractor.Defang)
Mimic.copy(Busybody.Intel)
Mimic.copy(Busybody.Intel.Normalise)
Mimic.copy(Busybody.Search)
Mimic.copy(Busybody.Sources)
Ecto.Adapters.SQL.Sandbox.mode(Busybody.Repo, :manual)

# Tests never ask a DNS server. These are the only names they know.
:inet_db.set_lookup([:file])
:inet_db.add_host({127, 0, 0, 1}, [~c"localhost"])
:inet_db.add_host({169, 254, 169, 254}, [~c"metadata.example"])
:inet_db.add_host({0xFD00, 0, 0, 0, 0, 0, 0, 1}, [~c"internal6.example"])

:inet_db.add_host({8, 8, 8, 8}, [
  ~c"lists.example",
  ~c"taxii.example",
  ~c"threatfox-api.abuse.ch",
  ~c"urlhaus-api.abuse.ch",
  ~c"mb-api.abuse.ch"
])
