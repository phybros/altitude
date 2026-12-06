# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src

COPY . .
# go.sum is created (and checked against sum.golang.org) if it isn't committed yet.
RUN go mod tidy && go mod verify

# The SQLite driver uses cgo; link everything statically so the binary runs on
# a distroless base with no libc.
RUN CGO_ENABLED=1 go build -trimpath \
      -tags "sqlite_omit_load_extension,netgo,osusergo" \
      -ldflags "-s -w -linkmode external -extldflags -static" \
      -o /out/altitude . \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/altitude /altitude
COPY --from=build --chown=65532:65532 /out/data /data
ENV LISTEN_ADDR=:8080 \
    DATABASE_URL=sqlite:/data/altitude.db
VOLUME /data
EXPOSE 8080
USER nonroot
HEALTHCHECK --interval=30s --timeout=5s CMD ["/altitude", "healthcheck"]
ENTRYPOINT ["/altitude"]
