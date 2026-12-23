FROM ubuntu:26.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3 systemd dbus netplan.io nftables iproute2 passwd openssl ca-certificates openvpn \
    strongswan-charon strongswan-swanctl libcharon-extra-plugins libstrongswan-extra-plugins \
    suricata tcpdump nginx haproxy && rm -rf /var/lib/apt/lists/*
