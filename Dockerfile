FROM golang:1.24 AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/domainwatch ./cmd/domainwatch

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/domainwatch /domainwatch
USER 65534:65534
EXPOSE 9199
ENTRYPOINT ["/domainwatch"]
CMD ["serve", "-targets", "/targets.txt"]
