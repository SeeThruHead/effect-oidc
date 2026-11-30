FROM oven/bun:1.4.4 AS build

WORKDIR /repo

COPY . .

RUN bun install --frozen-lockfile --ignore-scripts

RUN cd apps/docs && bun run build /site && bun run build:server

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=build /repo/apps/docs/dist/effect-oidc-docs /usr/local/bin/effect-oidc-docs

COPY --from=build /site /site

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/effect-oidc-docs"]
