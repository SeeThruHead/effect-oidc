FROM oven/bun:1.4.4 AS build

WORKDIR /repo

COPY . .

RUN bun install --frozen-lockfile --ignore-scripts

RUN cd apps/server && bun run build

RUN mkdir /empty

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=build /repo/apps/server/dist/effect-oidc /usr/local/bin/effect-oidc

COPY --from=build --chown=nonroot:nonroot /empty /data

VOLUME /data

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/effect-oidc"]

CMD ["serve"]
