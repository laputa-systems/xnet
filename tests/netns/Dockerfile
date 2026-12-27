# Pinned namespace/NAT harness image for xnet qualification.
# Base digest is alpine:3.25 from sources.lock.json devtools[alpine-oci].
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache \
    iproute2=7.3.0-r0 \
    wireguard-tools=1.0.20260223-r1 \
    nftables=1.1.7-r1 \
    tcpdump=4.99.7-r0
