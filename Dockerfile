FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
ARG VERSION=dev
ARG BUILT=0
RUN mkdir -p /out/dl && for t in linux/amd64 linux/arm64 windows/amd64; do \
      os=${t%/*}; arch=${t#*/}; ext=; [ $os = windows ] && ext=.exe; \
      GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w -X portier/internal/proto.Version=$VERSION -X portier/internal/proto.Built=$BUILT" -o /out/dl/portier-$os-$arch$ext ./cmd/portier || exit 1; \
    done && cp /out/dl/portier-linux-$(go env GOARCH) /out/portier

# Bazy geolokalizacji (DB-IP Lite, CC BY 4.0). Zapytania idą do pliku, nie do internetu.
FROM golang:1.27-trixie AS geo
ARG CITY=2.3.2026060513
ARG ASN=2.3.2026061719
WORKDIR /geo
RUN R=https://registry.npmjs.org/@ip-location-db \
 && curl -fsSL $R/dbip-city-mmdb/-/dbip-city-mmdb-$CITY.tgz | tar xz --strip-components=1 \
 && curl -fsSL $R/asn-mmdb/-/asn-mmdb-$ASN.tgz | tar xz --strip-components=1 \
 && rm -f asn-ipv4.mmdb asn-ipv6.mmdb package.json README.md && test -s asn.mmdb && test -s dbip-city-ipv4.mmdb

# systemd daje journalctl, którego agent używa do logowań SSH
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends systemd ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=geo /geo /app/geo
COPY --from=build /out/dl /app/dl
COPY --from=build /out/portier /usr/local/bin/portier
ENV PORTIER_DATA=/data PORTIER_GEO=/app/geo PORTIER_DL=/app/dl
VOLUME /data
ENTRYPOINT ["portier"]
CMD ["server"]
