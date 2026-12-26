# Build go
FROM golang:1.27.3-alpine AS builder
ARG VERSION=docker
WORKDIR /app
COPY . .
ENV CGO_ENABLED=0
RUN GOEXPERIMENT=jsonv2 go mod download
RUN GOEXPERIMENT=jsonv2 go build -v -o ./output/node -trimpath -ldflags "-X 'github.com/archnets/node/cmd.version=${VERSION}' -s -w -buildid= -checklinkname=0"

# Download geo data files
FROM alpine AS geodata
RUN apk --no-cache add curl
WORKDIR /geodata
# Standard geo files (Loyalsoldier)
RUN curl -fsSL -o geoip.dat https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat \
    && curl -fsSL -o geosite.dat https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat
# Iran-specific geo files (Chocolate4U)
RUN curl -fsSL -o geoip_iran.dat https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip.dat \
    && curl -fsSL -o geosite_iran.dat https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite.dat

# Telegram MTProto proxy sidecar (mtg-multi)
FROM alpine AS mtg
ARG MTG_MULTI_VERSION=v1.17.0
ARG TARGETARCH=amd64
ARG TARGETVARIANT=
RUN apk --no-cache add curl tar \
    && arch="${TARGETARCH:-amd64}" \
    && if [ "$arch" = "arm" ]; then arch="arm${TARGETVARIANT:-v7}"; fi \
    && curl -fsSL -o /tmp/mtg-multi.tar.gz \
       "https://github.com/MHSanaei/mtg-multi/releases/download/${MTG_MULTI_VERSION}/mtg-multi-${MTG_MULTI_VERSION#v}-linux-${arch}.tar.gz" \
    && mkdir -p /tmp/mtg-multi \
    && tar -xzf /tmp/mtg-multi.tar.gz -C /tmp/mtg-multi \
    && bin="$(find /tmp/mtg-multi -type f -name mtg-multi | head -n1)" \
    && test -n "$bin" \
    && install -m 755 "$bin" /mtg-multi

# Release
FROM  alpine
# Install necessary tools
RUN  apk --update --no-cache add tzdata ca-certificates \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
RUN mkdir /etc/archnets/
COPY --from=builder /app/output/node /usr/local/bin
COPY --from=geodata /geodata/*.dat /usr/local/bin/
COPY --from=mtg /mtg-multi /usr/local/bin/mtg-multi

ENTRYPOINT [ "node", "server", "--config", "/etc/archnets/config.yml"]
