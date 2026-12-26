FROM hexpm/elixir:1.20.5-erlang-29.2.1-debian-trixie-20261218-slim@sha256:c371debfc69922b7effc240b8bf86b8a012c8b8c7edc2279ab3b426f3d867d25 AS build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates git
WORKDIR /build
ENV MIX_ENV=prod
RUN mix local.hex --force && mix local.rebar --force

COPY mix.exs mix.lock ./
RUN mix deps.get --only prod --check-locked
COPY config/config.exs config/prod.exs config/
RUN mix deps.compile && mix assets.setup

COPY lib lib
COPY priv priv
COPY assets assets
# The scripts of the components are extracted by the compiler, so the assets come after it.
RUN mix compile --warnings-as-errors && mix assets.deploy
COPY config/runtime.exs config/
COPY rel rel
RUN mix release

FROM debian:trixie-20261218-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libncurses6 libssl3t64 libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin busybody \
    && install -d -o busybody -g busybody -m 700 /data/keys
COPY --from=build /build/_build/prod/rel/busybody /app

USER busybody
ENV LANG=C.UTF-8 PHX_SERVER=true RELEASE_TMP=/tmp
EXPOSE 4000
# The image has no curl, and a release without distribution has no `rpc`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s CMD ["bash", "-c", \
  "exec 3<>/dev/tcp/127.0.0.1/4000 && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '^HTTP/1.[01] 200' <&3"]
CMD ["/app/bin/busybody", "start"]
