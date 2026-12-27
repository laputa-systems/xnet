# Pinned namespace/NAT and N1 qualification harness image for xnet.
# Base digest is alpine:3.25 from sources.lock.json devtools[alpine-oci].
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache \
    iproute2=7.3.0-r0 \
    iproute2-tc=7.3.0-r0 \
    iproute2-ss=7.3.0-r0 \
    wireguard-tools=1.0.20260223-r1 \
    nftables=1.1.7-r1 \
    conntrack-tools=1.4.9-r0 \
    tcpdump=4.99.7-r0 \
    openssh=10.6_p2-r0 \
    busybox=1.38.0-r13 \
    curl=8.24.0-r0 \
    openssl=3.5.10-r0 \
    openssl-dev=3.5.10-r0 \
    openssl-libs-static=3.5.10-r0 \
    build-base=0.5-r4
