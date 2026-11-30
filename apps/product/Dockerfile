FROM oven/bun:1.4.4 AS build

WORKDIR /repo

COPY . .

RUN bun install --frozen-lockfile --ignore-scripts

RUN cd apps/product && bun run build

RUN mkdir /empty

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=build /repo/apps/product/dist/effect-oidc-product /usr/local/bin/effect-oidc-product

COPY --from=build --chown=nonroot:nonroot /empty /data

VOLUME /data

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/effect-oidc-product"]

CMD ["serve"]
