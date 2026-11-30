# syntax=docker/dockerfile:1
# Two stages: build a static Go binary (running the tests on the way), then
# copy it into a distroless image that has no shell and runs as non-root.

FROM golang:1.24-alpine AS build
WORKDIR /src
COPY sensor/ ./
RUN go vet ./... && go test ./... \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/artex-honeypot . \
 && mkdir -p /out/logs

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/artex-honeypot /artex-honeypot
COPY --from=build --chown=65532:65532 /out/logs /logs
USER 65532:65532
EXPOSE 8787
VOLUME ["/logs"]
ENTRYPOINT ["/artex-honeypot"]
