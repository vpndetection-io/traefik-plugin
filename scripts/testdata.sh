#!/bin/bash
# Writes testdata/, a small copy of each VPNDetection database the plugin reads, with the mmdb command-line tool
# (https://github.com/internetdata/mmdb): bash scripts/testdata.sh
set -euo pipefail
cd "$(dirname "$0")/../testdata"

build() {
    mmdb import --no-network --size "$1" /dev/stdin "$2.mmdb" --csv > /dev/null
}

build 24 vpn_ip_v1 <<'CSV'
network,provider,confidence,last_seen
185.65.134.1/32,mullvad,high,2026-12-23
2a03:1b20::/32,mullvad,high,2026-12-23
CSV
build 28 vpn_ip_extended_v1 <<'CSV'
network,provider,method,confidence,last_seen
45.33.33.1/32,example,scan,low,2026-12-23
CSV
build 24 tor_ip_v1 <<'CSV'
network,confidence,last_seen
171.25.193.25/32,high,2026-12-23
CSV
build 24 relay_ip_v1 <<'CSV'
network,provider,confidence,last_seen
172.225.46.64/28,icloud_private_relay,high,2026-12-23
CSV
build 32 hosting_ip_v1 <<'CSV'
network,provider,confidence,last_seen
8.8.8.0/24,google,high,2026-12-23
66.249.66.0/24,google,high,2026-12-23
172.225.46.0/24,akamai,high,2026-12-23
185.65.134.0/24,,medium,2026-12-23
CSV
build 24 pubproxy_ip_7d_v1 <<'CSV'
network,exit,entry,protocols
45.33.32.156/32,true,false,http
45.33.32.157/32,false,true,http
CSV
build 24 dcproxy_ip_30d_v1 <<'CSV'
network,provider,hits
45.33.32.158/32,example,3
CSV
build 24 dcproxy_ip_1d_v1 <<'CSV'
network,provider,hits
45.33.32.159/32,example,1
CSV
build 24 bot_ip_v1 <<'CSV'
network,provider,verified_by
66.249.66.0/27,google,ip_list
45.33.32.158/32,example,
CSV
# One the plugin has no use for, which it says and leaves.
build 24 cdn_ip_v1 <<'CSV'
network,provider,confidence
2606:4700::/32,cloudflare,high
CSV

