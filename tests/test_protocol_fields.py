#!/usr/bin/env python3
"""End-to-end protocol field tests for subconverter.

Every sample below is fed to the generator twice: once as a Clash/mihomo
YAML subscription and once as a base64 encoded URI list.  The resulting
artifacts are parsed and the protocol fields are compared against the
values documented by the target application:

    Clash / mihomo  https://wiki.metacubex.one/config/proxies/
    Surge           https://manual.nssurge.com/policies/*.md
    Surfboard       https://getsurfboard.com/docs/profile-format/proxy/
    Loon            https://nsloon.app/LoonManual/#/cn/node
    Quantumult X    https://github.com/crossutility/Quantumult-X (sample.conf)
    sing-box        https://sing-box.sagernet.org/configuration/outbound/
    mellow / sssub  subconverter output formats (no external spec)

Protocol implementations used as reference when checking URIs:

    hysteria          https://github.com/apernet/hysteria
    shadowsocks-rust  https://github.com/shadowsocks/shadowsocks-rust
    Xray-core         https://github.com/XTLS/Xray-core
    v2ray-core        https://github.com/v2fly/v2ray-core

Only the Python standard library is used.  Run with:

    python3 tests/test_protocol_fields.py [--binary build/subconverter]
                                          [--keep] [--strict]

Known implementation bugs are reported as XFAIL (the test pins the current
behaviour so it flips to PASS once the exporter/parser is fixed).  The
process exits non-zero only for unexpected failures; --strict also fails on
known bugs.  A protocol x target coverage matrix and the bug summary are
printed at the end.
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TARGETS = ["clash", "surge", "surfboard", "loon", "quanx",
           "singbox", "mellow", "sssub", "mixed"]
TARGET_WIDTH = {"clash": 5, "surge": 5, "surfboard": 9, "loon": 4,
                "quanx": 5, "singbox": 7, "mellow": 6, "sssub": 5,
                "mixed": 5}

PROTOCOLS = ["SS", "SSR", "VMess", "VLESS", "Trojan", "Hysteria",
             "Hysteria2", "TUIC", "Snell", "SOCKS5", "HTTP", "WireGuard",
             "AnyTLS", "Mieru", "Naive", "Sudoku", "Tsubasa"]

# Which target can express which protocol.  Derived from the exporter
# switches in src/generator/config/subexport.cpp and the official manuals.
SUPPORT = {
    "SS":        {"clash", "surge", "surfboard", "loon", "quanx", "singbox",
                  "mellow", "sssub", "mixed"},
    "SSR":       {"clash", "loon", "quanx", "sssub", "mixed"},
    "VMess":     {"clash", "surge", "surfboard", "loon", "quanx", "singbox",
                  "mellow", "mixed"},
    "VLESS":     {"clash", "surge", "surfboard", "loon", "quanx", "singbox"},
    "Trojan":    {"clash", "surge", "surfboard", "loon", "quanx", "singbox",
                  "mixed"},
    "Hysteria":  {"clash", "singbox"},
    "Hysteria2": {"clash", "surge", "surfboard", "loon", "quanx", "singbox"},
    "TUIC":      {"clash", "surge", "surfboard", "singbox"},
    "Snell":     {"clash", "surge", "surfboard", "loon"},
    "SOCKS5":    {"clash", "surge", "surfboard", "loon", "quanx", "singbox",
                  "mellow"},
    "HTTP":      {"clash", "surge", "surfboard", "loon", "quanx", "singbox",
                  "mellow"},
    "WireGuard": {"clash", "surge", "surfboard", "loon", "singbox", "mixed"},
    "AnyTLS":    {"clash", "surge", "surfboard", "loon", "quanx", "singbox"},
    "Mieru":     {"clash", "quanx", "loon"},
    "Naive":     {"clash", "singbox", "mixed"},
    "Sudoku":    {"clash"},
    "Tsubasa":   {"clash", "mixed"},
}

# Clash/mihomo YAML samples.  Every field name follows the mihomo manual;
# the URI list below exercises the same field set through share links.
SAMPLES_YAML = """proxies:
  - name: "P-SS"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: "ss-pass-123"
    udp: true
    plugin: obfs
    plugin-opts:
      mode: http
      host: obfs.example.com
  - name: "P-SS-Basic"
    type: ss
    server: ss-basic.example.com
    port: 8389
    cipher: chacha20-ietf-poly1305
    password: "ss-basic-pass"
    udp: true
  - name: "P-SSR"
    type: ssr
    server: ssr.example.com
    port: 8399
    cipher: aes-256-cfb
    password: "ssr-pass-456"
    protocol: auth_chain_a
    protocol-param: "9555:user"
    obfs: tls1.2_ticket_auth
    obfs-param: "download.example.com"
    udp: true
  - name: "P-SSR-Plain"
    type: ssr
    server: ssr-plain.example.com
    port: 8400
    cipher: aes-128-cfb
    password: "ssr-plain-pass"
    protocol: origin
    obfs: plain
  - name: "P-VMess"
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 0233d11c-15a4-47d3-ade3-48ffca0ce119
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: vm-sni.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /vm-ws
      headers:
        Host: vm-ws.example.com
    alpn:
      - h2
      - http/1.1
    client-fingerprint: chrome
  - name: "P-VLESS"
    type: vless
    server: vless.example.com
    port: 8443
    uuid: 52396e06-041a-4cc2-be5c-8525eb457809
    udp: true
    tls: true
    flow: xtls-rprx-vision
    servername: vless-sni.example.com
    skip-cert-verify: true
    reality-opts:
      public-key: k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk
      short-id: "0123456789abcdef"
  - name: "P-VLESS-WS"
    type: vless
    server: vless-ws.example.com
    port: 8444
    uuid: 6b1f3c2a-9d4e-4f7b-8a2c-3e5d7f9b1a2c
    udp: true
    tls: true
    servername: vlessws-sni.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /vl-ws
      headers:
        Host: vl-ws.example.com
    alpn:
      - h2
      - http/1.1
    client-fingerprint: chrome
  - name: "P-VLESS-RealityWS"
    type: vless
    server: vless-rws.example.com
    port: 8445
    uuid: 9c8b7a65-4321-4def-80ab-cd12ef345678
    udp: true
    tls: true
    servername: vlessrws-sni.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /vr-ws
      headers:
        Host: vr-ws.example.com
    reality-opts:
      public-key: k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk
      short-id: "0123456789abcdef"
  - name: "P-VLESS-RealityXHTTP"
    type: vless
    server: vless-rxh.example.com
    port: 8446
    uuid: 7d2f9c81-5b3a-4e6e-9c1d-2f8e6a4b0c3d
    udp: true
    tls: true
    servername: vlessrxh-sni.example.com
    skip-cert-verify: true
    client-fingerprint: chrome
    network: xhttp
    xhttp-opts:
      path: /rxh
      mode: packet-up
    reality-opts:
      public-key: k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk
      short-id: "0123456789abcdef"
      support-x25519mlkem768: true
  - name: "P-Trojan"
    type: trojan
    server: trojan.example.com
    port: 9443
    password: "trojan-pass-789"
    udp: true
    sni: trojan-sni.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /tr-ws
      headers:
        Host: tr-ws.example.com
    alpn:
      - http/1.1
  - name: "P-VMess-Smux"
    type: vmess
    server: vm-smux.example.com
    port: 443
    uuid: 0233d11c-15a4-47d3-ade3-48ffca0ce119
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: vm-smux-sni.example.com
    client-fingerprint: firefox
    smux:
      enabled: true
      protocol: smux
      max-connections: 4
      padding: true
  - name: "P-Trojan-Smux"
    type: trojan
    server: trojan-smux.example.com
    port: 9443
    password: "trojan-smux-pass"
    udp: true
    sni: trojan-smux-sni.example.com
    skip-cert-verify: true
    smux:
      enabled: true
      protocol: yamux
      max-connections: 2
  - name: "P-VLESS-Smux"
    type: vless
    server: vless-smux.example.com
    port: 443
    uuid: 52396e06-041a-4cc2-be5c-8525eb457809
    udp: true
    smux:
      enabled: true
      protocol: h2mux
      max-connections: 3
      max-streams: 8
      padding: true
  - name: "P-Hysteria"
    type: hysteria
    server: hy.example.com
    port: 36712
    auth-str: "hy-auth"
    up: "20 Mbps"
    down: "100 Mbps"
    obfs: xplus
    sni: hy-sni.example.com
    skip-cert-verify: true
    alpn:
      - h3
    protocol: udp
  - name: "P-Hysteria2"
    type: hysteria2
    server: hy2.example.com
    port: 8443
    password: "hy2-pass"
    up: "30 Mbps"
    down: "150 Mbps"
    obfs: salamander
    obfs-password: "hy2-obfs"
    sni: hy2-sni.example.com
    skip-cert-verify: true
    alpn:
      - h3
  - name: "P-Hysteria2-Gecko"
    type: hysteria2
    server: hy2-gecko.example.com
    port: 8444
    password: "hy2-gecko-pass"
    up: "20 Mbps"
    down: "100 Mbps"
    obfs: gecko
    obfs-password: "hy2-gecko-obfs"
    sni: hy2-gecko-sni.example.com
    skip-cert-verify: true
  - name: "P-TUIC"
    type: tuic
    server: tuic.example.com
    port: 10443
    uuid: 7d3a5c2e-1b4f-4a6d-9c8e-2f5b7a9d1c3e
    password: "tuic-pass"
    congestion-controller: bbr
    udp-relay-mode: native
    reduce-rtt: true
    sni: tuic-sni.example.com
    skip-cert-verify: true
    alpn:
      - h3
  - name: "P-Snell"
    type: snell
    server: snell.example.com
    port: 6160
    psk: "snell-psk"
    version: 4
    obfs-opts:
      mode: http
      host: snell-obfs.example.com
  - name: "P-SOCKS"
    type: socks5
    server: socks.example.com
    port: 1080
    username: socks-user
    password: "socks-pass"
    udp: true
  - name: "P-HTTP"
    type: http
    server: http.example.com
    port: 8080
    username: http-user
    password: "http-pass"
    tls: true
    sni: http-sni.example.com
    skip-cert-verify: true
  - name: "P-HTTP-Plain"
    type: http
    server: http-plain.example.com
    port: 8081
    username: http-plain-user
    password: "http-plain-pass"
  - name: "P-WG"
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 172.16.0.2
    ipv6: "fd01::2"
    private-key: "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E="
    public-key: "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY="
    pre-shared-key: "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE="
    mtu: 1280
    udp: true
    persistent-keepalive: 45
  - name: "P-WG-Alias"
    type: wireguard
    server: wg-alias.example.com
    port: 51821
    ip: 172.16.0.3
    ipv6: "fd01::3"
    private-key: "cHJpdmF0ZS1rZXktYWxpYXM="
    public-key: "cHVibGljLWtleS1hbGlhcw=="
    preshared-key: "YWxpYXMtcHNr"
    mtu: 1420
    udp: true
    keepalive: 30
  - name: "P-AnyTLS"
    type: anytls
    server: anytls.example.com
    port: 443
    password: "anytls-pass"
    sni: anytls-sni.example.com
    skip-cert-verify: true
    udp: true
  - name: "P-Mieru"
    type: mieru
    server: mieru.example.com
    port: 8964
    username: "mieru-user"
    password: "mieru-pass"
    transport: TCP
    udp: true
  - name: "P-Mieru-PortRange"
    type: mieru
    server: mieru-range.example.com
    port: 9000
    port-range: "9000-9999"
    username: "mieru-range-user"
    password: "mieru-range-pass"
    transport: UDP
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: NO_WAIT
    traffic-pattern: "mieru pattern"
  - name: "P-Sudoku"
    type: sudoku
    server: sudoku.example.com
    port: 8443
    key: "sudoku-user-key"
    aead-method: chacha20-poly1305
    padding-min: 10
    padding-max: 20
    table-type: prefer_ascii
    http-mask: true
    http-mask-mode: stream
    http-mask-tls: true
    http-mask-host: mask.example.com
    http-mask-multiplex: mux
    path-root: /root
    enable-pure-downlink: true
    custom-table: "custom table"
    custom-tables:
      - "table one"
      - "table two"
    handshake-timeout: 5
  - name: "P-Sudoku-V2"
    type: sudoku
    server: sudoku-v2.example.com
    port: 8444
    key: "sudoku-v2-user-key"
    server-key: "sudoku-v2-server-key"
    padding-rate: 0.25
    table-type: prefer_entropy
    udp-mode: force
    conns: 4
    http-mask: false
    http-mask-mode: stream
    http-mask-tls: true
    http-mask-host: v2-mask.example.com
    http-mask-multiplex: v2-mux
    path-root: /v2root
"""

YAML_SAMPLES = {
    "SS": ["P-SS", "P-SS-Basic"],
    "SSR": ["P-SSR", "P-SSR-Plain"],
    "VMess": ["P-VMess"],
    "VLESS": ["P-VLESS", "P-VLESS-WS", "P-VLESS-RealityWS",
              "P-VLESS-RealityXHTTP"],
    "Trojan": ["P-Trojan"],
    "Hysteria": ["P-Hysteria"],
    "Hysteria2": ["P-Hysteria2", "P-Hysteria2-Gecko"],
    "TUIC": ["P-TUIC"],
    "Snell": ["P-Snell"],
    "SOCKS5": ["P-SOCKS"],
    "HTTP": ["P-HTTP", "P-HTTP-Plain"],
    "WireGuard": ["P-WG", "P-WG-Alias"],
    "AnyTLS": ["P-AnyTLS"],
    "Mieru": ["P-Mieru", "P-Mieru-PortRange"],
    "Sudoku": ["P-Sudoku", "P-Sudoku-V2"],
}

# Share-link samples.  ALPN values in the VLESS/Trojan links are deliberately
# percent encoded: RFC 3986 query values must be decoded before use.
SS_URI_USERINFO = base64.urlsafe_b64encode(
    b"aes-256-gcm:uri-ss-pass").decode().rstrip("=")
SSR_URI_PASS = base64.urlsafe_b64encode(b"ssr-uri-pass").decode()
SSR_URI_PAYLOAD = base64.urlsafe_b64encode(
    ("ssr-uri.example.com:8399:auth_chain_a:aes-256-cfb:"
     "tls1.2_ticket_auth:" + SSR_URI_PASS +
     "/?remarks=" + base64.urlsafe_b64encode(b"U-SSR").decode() +
     "&protoparam=" + base64.urlsafe_b64encode(b"9555:uri").decode() +
     "&obfsparam=" + base64.urlsafe_b64encode(
         b"download.uri.example.com").decode()).encode()
).decode()
VMESS_URI_JSON = {
    "v": "2", "ps": "U-VMess", "add": "vm-uri.example.com", "port": "443",
    "id": "11111111-2222-4333-8444-555555555555", "aid": "0",
    "scy": "auto", "net": "ws", "type": "none", "host": "vm-uri-ws.example.com",
    "path": "/uri-ws", "tls": "tls", "sni": "vm-uri-sni.example.com",
    "alpn": "h2,http/1.1", "fp": "chrome", "allowInsecure": "true",
    "udp": "true",
}

URI_SAMPLES = [
    ("SS", "U-SS",
     "ss://%s@ss-uri.example.com:8388/?plugin=obfs-local%%3Bobfs%%3Dhttp"
     "%%3Bobfs-host%%3Dobfs-uri.example.com&udp=1#U-SS" % SS_URI_USERINFO),
    ("SSR", "U-SSR", "ssr://" + SSR_URI_PAYLOAD + "#U-SSR"),
    ("VMess", "U-VMess",
     "vmess://" + base64.b64encode(
         json.dumps(VMESS_URI_JSON, separators=(",", ":")).encode()).decode()),
    ("VLESS", "U-VLESS",
     "vless://66666666-7777-4888-9999-aaaaaaaaaaaa@vless-uri.example.com:8444"
     "?encryption=none&security=tls&sni=vless-uri-sni.example.com"
     "&type=ws&host=vless-uri-ws.example.com&path=%2Furi-ws"
     "&alpn=h2%2Chttp%2F1.1&fp=chrome&allowInsecure=1&udp=1#U-VLESS"),
    ("Trojan", "U-Trojan",
     "trojan://trojan-uri-pass@trojan-uri.example.com:9443"
     "?sni=trojan-uri-sni.example.com&type=ws&path=%2Furi-ws"
     "&host=trojan-uri-ws.example.com&alpn=http%2F1.1"
     "&allowInsecure=1&udp=1#U-Trojan"),
    ("Hysteria", "U-Hysteria",
     "hysteria://hy-uri.example.com:36712?auth=hy-uri-auth&upmbps=20"
     "&downmbps=100&obfs=xplus&peer=hy-uri-sni.example.com"
     "&insecure=1&alpn=h3#U-Hysteria"),
    ("Hysteria2", "U-Hysteria2",
     "hysteria2://hy2-uri-pass@hy2-uri.example.com:8443"
     "?sni=hy2-uri-sni.example.com&insecure=1&obfs=salamander"
     "&obfs-password=hy2-uri-obfs&up=30&down=150&alpn=h3#U-Hysteria2"),
    ("TUIC", "U-TUIC",
     "tuic://77777777-8888-4999-aaaa-bbbbbbbbbbbb:tuic-uri-pass"
     "@tuic-uri.example.com:10443?sni=tuic-uri-sni.example.com&alpn=h3"
     "&congestion_control=bbr&udp_relay_mode=native&reduce_rtt=1"
     "&insecure=1#U-TUIC"),
    ("AnyTLS", "U-AnyTLS",
     "anytls://anytls-uri-pass@anytls-uri.example.com:443"
     "?sni=anytls-uri-sni.example.com&insecure=1#U-AnyTLS"),
    ("SOCKS5", "U-SOCKS",
     "socks://%s@socks-uri.example.com:1080#U-SOCKS" % base64.urlsafe_b64encode(
         b"socks-uri-user:socks-uri-pass").decode().rstrip("=")),
    ("WireGuard", "U-WG",
     "wireguard://JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY="
     "@wg-uri.example.com:51820/?private-key="
     "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E%3D"
     "&self-ip=172.16.1.2&self-ip-v6=fd02%3A%3A2"
     "&preshared-key=yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE%3D"
     "&mtu=1280&allowed-ips=0.0.0.0%2F0%2C%20%3A%3A%2F0"
     "&keepalive=45&udp=1#U-WG"),
    ("Sudoku", "U-Sudoku",
     "sudoku://sudoku-uri-key@sudoku-uri.example.com:8443"
     "?aead-method=chacha20-poly1305&padding-min=5&padding-max=9"
     "&table-type=prefer_ascii&http-mask=1&http-mask-mode=stream"
     "&http-mask-tls=1&http-mask-host=mask-uri.example.com"
     "&http-mask-multiplex=mux-uri&path-root=/uri-root#U-Sudoku"),
    ("Sudoku", "U-Sudoku-V2",
     "sudoku://sudoku-v2-uri-key@sudoku-v2-uri.example.com:8444"
     "?server-key=sudoku-v2-server-key&padding-rate=0.5&udp-mode=off"
     "&conns=3&table-type=prefer_entropy&http-mask-tls=1"
     "&http-mask-host=hm-uri.example.com&http-mask-mode=stream"
     "&path-root=/uri-v2-root#U-Sudoku-V2"),
]

URI_SAMPLE_NAMES = {proto: [name] for proto, name, _ in URI_SAMPLES}

# NaiveProxy share links (v2rayN / NekoBox syntax), fed to the generator as a
# URI list and exported to the link and Clash/mihomo targets:
# https://github.com/klzgrad/naiveproxy and sing-box's naive outbound.
NAIVE_URI_SAMPLES = [
    ("N-Naive",
     "naive+https://naive-user:naive-pass@naive.example.com:8443"
     "?sni=naive-sni.example.com&insecure-concurrency=4#N-Naive"),
    ("N-Naive-QUIC",
     "naive+quic://naive-quic-user:naive-quic-pass"
     "@naive-quic.example.com:443#N-Naive-QUIC"),
    ("N-Naive-PassOnly",
     "naive+https://naive-only-pass@naive-bare.example.com"
     "#N-Naive-PassOnly"),
    ("N-Naive-IPv6",
     "naive+https://naive-v6-user:naive-v6-pass@[2001:db8::1]:8443"
     "#N-Naive-IPv6"),
    ("N-Naive-HTTP",
     "naive+http://naive-http-user:naive-http-pass"
     "@naive-http.example.com:8080#N-Naive-HTTP"),
]
NAIVE_SAMPLE_NAMES = [name for name, _ in NAIVE_URI_SAMPLES]
NAIVE_SUB = "sub_naive_b64.txt"

# Same naive nodes expressed as a sing-box JSON config used as the source,
# to cover explodeSingbox's naive/ssh/snell branches.
SINGBOX_SOURCE_NAME = "sub_naive_singbox.json"
SINGBOX_SOURCE = """{
  "log": {"level": "info"},
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
  ],
  "outbounds": [
    {"type": "naive", "tag": "N-Naive",
     "server": "naive.example.com", "server_port": 8443,
     "username": "naive-user", "password": "naive-pass",
     "insecure_concurrency": 4,
     "extra_headers": {"X-Singbox": "one"},
     "udp_over_tcp": {"enabled": true, "version": 2},
     "tls": {"enabled": true, "server_name": "naive-sni.example.com",
             "certificate": "SINGBOX-CA-PEM",
             "ech": {"enabled": true,
                     "config": "-----BEGIN ECH CONFIGS-----\\nRUNIQ09ORklH\\n-----END ECH CONFIGS-----",
                     "query_server_name": "ech-src.example.com"}}},
    {"type": "naive", "tag": "N-Naive-QUIC",
     "server": "naive-quic.example.com", "server_port": 443,
     "username": "naive-quic-user", "password": "naive-quic-pass",
     "quic": true,
     "tls": {"enabled": true}},
    {"type": "naive", "tag": "N-Naive-PassOnly",
     "server": "naive-bare.example.com", "server_port": 443,
     "password": "naive-only-pass",
     "tls": {"enabled": true}},
    {"type": "naive", "tag": "N-Naive-IPv6",
     "server": "2001:db8::1", "server_port": 8443,
     "username": "naive-v6-user", "password": "naive-v6-pass",
     "tls": {"enabled": true}},
    {"type": "ssh", "tag": "S-SSH",
     "server": "ssh.example.com", "server_port": 2222,
     "user": "ssh-user", "password": "ssh-pass",
     "private_key": "ssh-private-key-blob",
     "private_key_passphrase": "ssh-key-pass",
     "host_key": ["ssh-ed25519 AAAA-SSH-HOSTKEY"],
     "host_key_algorithms": ["ssh-ed25519-algo-only"]},
    {"type": "snell", "tag": "S-Snell",
     "server": "snell.example.com", "server_port": 8388,
     "version": 4, "psk": "snell-psk",
     "obfs_mode": "http", "obfs_host": "snell-obfs.example.com"}
  ],
  "route": {"rules": [{"action": "sniff"}], "final": "N-Naive"}
}
"""

# Naive nodes expressed as a mihomo Clash YAML source, covering the
# `type: naive` branch of explodeClash and the Clash round trip.
NAIVE_CLASH_SOURCE_NAME = "sub_naive_clash.yaml"
NAIVE_CLASH_SOURCE = """proxies:
  - name: "N-Clash-Https"
    type: naive
    server: naive-clash.example.com
    port: 8443
    username: "clash-user"
    password: "clash-pass"
    protocol: https
    sni: clash-sni.example.com
    skip-cert-verify: true
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
    insecure-concurrency: 3
    idle-timeout: 600
    tunnel-timeout: 1800
    extra-headers: "X-Example: value"
    ca: "TEST-CA-PEM"
    ech-opts:
      enable: true
      config: "RUNIQ09ORklH"
      query-server-name: ech.example.com
    ip-version: dual
    dialer-proxy: "DIRECT"
  - name: "N-Clash-Http"
    type: naive
    server: naive-http.example.com
    port: 8080
    username: "http-user"
    password: "http-pass"
    protocol: http
  - name: "N-Clash-Quic"
    type: naive
    server: naive-quic2.example.com
    port: 443
    password: "quic-pass"
    protocol: quic
"""

# ---------------------------------------------------------------------------
# Known implementation bugs (xfail registry)
# ---------------------------------------------------------------------------

BUGS = [
    ("B1",
     "VLESS Clash-YAML parser overwrites ws Host with the SNI when "
     "reality-opts is present without servername; every target then sees "
     "the SNI as WebSocket Host",
     "src/parser/subparser.cpp:3736-3746 (explodeClash, vless case)"),
    ("B2",
     "Mellow exporter never assigns method/password/uuid/user/pass locals, "
     "so ss:// links lose cipher+password, vmess1:// loses uuid/network/tls "
     "and socks/http lose credentials",
     "src/generator/config/subexport.cpp:5943-6030 (proxyToMellow)"),
    ("B3",
     "sing-box Hysteria up_mbps/down_mbps are 0 because '20 Mbps' is passed "
     "to to_int; Hysteria/Hysteria2/TUIC outbounds get no tls block",
     "src/generator/config/subexport.cpp:6907-6966 (proxyToSingBox)"),
    ("B4",
     "sing-box TUIC outbound omits congestion_control, udp_relay_mode, "
     "zero_rtt_handshake and tls",
     "src/generator/config/subexport.cpp:6956-6966"),
    ("B5",
     "sing-box AnyTLS outbound emits users:[{username,password}] instead of "
     "the documented password field, and no tls block",
     "src/generator/config/subexport.cpp:7075-7089"),
    ("B6",
     "sing-box VLESS TLS block uses ws Host as server_name instead of SNI, "
     "drops alpn, and emits client fingerprint as tls.fingerprint instead of "
     "tls.utls (VMess/Trojan also ignore client-fingerprint)",
     "src/generator/config/subexport.cpp:7020-7052 and 7092-7110"),
    ("B7",
     "WITHDRAWN after verification: current Loon node manual documents the "
     "TLS SNI parameter as sni= (legacy tls-name= examples are obsolete), so "
     "the exporter already matches the documented syntax; no rename made",
     "n/a (verified against https://nsloon.app/docs/Node/)"),
    ("B8",
     "Surge HTTP proxy with tls=true is emitted as type 'http' plus "
     "tls=true instead of the documented 'https' type",
     "src/generator/config/subexport.cpp:3641-3672 (proxyToSurge)"),
    ("B9",
     "Quantumult X HTTP proxy over TLS drops tls-host (SNI)",
     "src/generator/config/subexport.cpp:5509-5538 (proxyToQuanX)"),
    ("B10",
     "TUIC share-link parser strips 'tuic://' into a local named tuic but "
     "keeps parsing the original string, producing uuid=tuic and a password "
     "containing '//uuid:password'",
     "src/parser/subparser.cpp:5083-5107 (explodeStdTUIC, line 5090)"),
    ("B11",
     "VLESS/Trojan/VMess share-link ALPN query values are not URL decoded "
     "and split, so Clash output contains 'h2%2Chttp%2F1.1' as one item",
     "src/parser/subparser.cpp:5510 (VLESS), 1627 (Trojan), 4520 (VMess)"),
    ("B12",
     "WireGuard share-link query values are not URL decoded: private-key / "
     "preshared-key keep %3D and allowed-ips/ipv6 keep %2F, %3A, %20 or +",
     "src/parser/subparser.cpp:4693-4706 (explodeStdWireguard)"),
    ("B13",
     "Documentation gaps / non-standard extras: Surge Hysteria2 "
     "upload-bandwidth; Surge TUIC congestion-controller; Loon Hysteria2 "
     "download-bandwidth/alpn/salamander-password; Clash WireGuard "
     "duplicates preshared-key; Loon writes interface-ipv6 where the manual "
     "shows interface-ipV6; mixed VMess/Trojan links keep only the first "
     "ALPN value",
     "n/a (field naming/fidelity notes)"),
    ("B14",
     "Clash/mihomo exporter writes VLESS reality-opts only inside the "
     "tcp/ws/grpc/quic transport cases; vless over xhttp (and http/h2) "
     "loses public-key, short-id and support-x25519mlkem768",
     "src/generator/config/subexport.cpp:2527/2585/2658/2691 write "
     "reality-opts per transport case; the xhttp case (2628-2631) omits it"),
]
BUG_TITLE = {bug[0]: bug[1] for bug in BUGS}
BUG_ORDER = [bug[0] for bug in BUGS]

# ---------------------------------------------------------------------------
# Result bookkeeping
# ---------------------------------------------------------------------------

FAILURES = []
XFAILS = []
CHECKS = 0
RESULTS = {}          # (protocol, target) -> {"pass":n,"fail":n,"xfail":n,"na":n}


def record(proto, target, kind):
    state = RESULTS.setdefault((proto, target),
                               {"pass": 0, "fail": 0, "xfail": 0, "na": 0})
    state[kind] += 1


def check(condition, label, proto, target):
    global CHECKS
    CHECKS += 1
    if condition:
        record(proto, target, "pass")
        print("  PASS  " + label)
    else:
        record(proto, target, "fail")
        print("  FAIL  " + label)
        FAILURES.append(label)


def check_bug(condition, label, proto, target, bug_id):
    """Assert current wrong behaviour as an expected failure (xfail)."""
    if condition:
        check(True, label + " (bug fixed)", proto, target)
    else:
        record(proto, target, "xfail")
        XFAILS.append((bug_id, label))
        print("  XFAIL [%s] %s" % (bug_id, label))


def check_absent(names, text, proto, target):
    found = [name for name in names if name_present(text, name)]
    ok = not found
    record(proto, target, "na" if ok else "fail")
    label = "%s/%s: protocol not exported (expected; %s)" % (
        target, proto, ", ".join(names))
    if ok:
        print("  N/A   " + label)
    else:
        print("  FAIL  " + label + " -- found " + ", ".join(found))
        FAILURES.append(label)


def name_present(text, name):
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(name) +
                     r"(?![A-Za-z0-9_-])", text) is not None


_MISSING = object()


def dget(obj, path, default=_MISSING):
    # Flat INI-style dicts use literal dotted keys such as "params.password".
    if isinstance(obj, dict) and path in obj:
        return obj[path]
    current = obj
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return default
            current = current[part]
        elif isinstance(current, list):
            if not part.isdigit() or int(part) >= len(current):
                return default
            current = current[int(part)]
        else:
            return default
    return current


def values_equal(got, want):
    if want is None:
        return got is _MISSING
    if got is _MISSING:
        return False
    if isinstance(want, bool):
        if isinstance(got, bool):
            return got == want
        return str(got).strip().lower() == ("true" if want else "false")
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return False
        return all(str(item).strip() == str(expected).strip()
                   for item, expected in zip(got, want))
    return str(got).strip() == str(want).strip()


def expect_fields(actual, expected, target, proto, sample):
    for path, want in expected.items():
        got = dget(actual, path)
        shown = "<missing>" if got is _MISSING else got
        check(values_equal(got, want),
              "%s/%s %s: %s == %r (got %r)" % (
                  target, proto, sample, path, want, shown),
              proto, target)


# ---------------------------------------------------------------------------
# Output parsers (block YAML subset, INI-style lines, JSON)
# ---------------------------------------------------------------------------

def strip_quotes(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def split_top(text, sep=","):
    parts, buf = [], []
    quote = None
    depth = 0
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            continue
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf).strip())
    return parts


def parse_yaml_scalar(text):
    return strip_quotes(text)


def parse_yaml_block(lines, index, indent):
    if index >= len(lines):
        return None, index
    if lines[index][1].startswith("- "):
        return parse_yaml_list(lines, index, indent)
    return parse_yaml_map(lines, index, indent)


def parse_yaml_list(lines, index, indent):
    result = []
    while (index < len(lines) and lines[index][0] == indent
           and lines[index][1].startswith("- ")):
        item = lines[index][1][2:].strip()
        index += 1
        if item[:1] in ("'", '"'):
            # a quoted list entry is a scalar even when it contains ":"
            result.append(parse_yaml_scalar(item))
        elif ": " in item or item.endswith(":"):
            # only "key: value" (or a trailing colon) is a map entry; plain
            # scalars such as host:port lists stay strings
            key, _, rest = item.partition(":")
            entry = {}
            key = key.strip()
            rest = rest.strip()
            if rest:
                entry[key] = parse_yaml_scalar(rest)
            elif index < len(lines) and lines[index][0] > indent:
                entry[key], index = parse_yaml_block(
                    lines, index, lines[index][0])
            else:
                entry[key] = ""
            if (index < len(lines) and lines[index][0] > indent
                    and not lines[index][1].startswith("- ")):
                extra, index = parse_yaml_map(
                    lines, index, lines[index][0])
                entry.update(extra)
            result.append(entry)
        else:
            result.append(parse_yaml_scalar(item))
    return result, index


def parse_yaml_map(lines, index, indent):
    result = {}
    while (index < len(lines) and lines[index][0] == indent
           and not lines[index][1].startswith("- ")):
        content = lines[index][1]
        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        index += 1
        if not rest:
            if index < len(lines) and lines[index][0] > indent:
                value, index = parse_yaml_block(
                    lines, index, lines[index][0])
            else:
                value = ""
            result[key] = value
        else:
            result[key] = parse_yaml_scalar(rest)
    return result, index


def parse_block_yaml(text):
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.strip() in ("---", "..."):
            continue
        lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))
    if not lines:
        return {}
    value, _ = parse_yaml_block(lines, 0, lines[0][0])
    return value


def clash_proxies(text):
    data = parse_block_yaml(text)
    proxies = data.get("proxies") or []
    return {entry.get("name"): entry for entry in proxies
            if isinstance(entry, dict)}


def parse_ini_proxy(text, name):
    match = re.search(r"(?m)^[ \t]*" + re.escape(name) +
                      r"[ \t]*=[ \t]*(.*)$", text)
    if not match:
        return None
    tokens = split_top(match.group(1).strip())
    ptype = tokens[0].strip()
    if ptype.lower() == "wireguard":
        params = {}
        for token in tokens[1:]:
            key, sep, value = token.partition("=")
            if sep:
                params[key.strip()] = strip_quotes(value)
        return {"type": ptype, "server": None, "port": None,
                "params": params, "pos": []}
    server = tokens[1].strip() if len(tokens) > 1 else None
    port = tokens[2].strip() if len(tokens) > 2 else None
    params, pos = {}, []
    for token in tokens[3:]:
        if "=" in token and not token.lstrip().startswith(('"', "'")):
            key, _, value = token.partition("=")
            params[key.strip()] = strip_quotes(value)
        else:
            pos.append(strip_quotes(token))
    return {"type": ptype, "server": server, "port": port,
            "params": params, "pos": pos}


def flatten_ini(parsed):
    flat = {"type": parsed["type"], "server": parsed["server"],
            "port": parsed["port"]}
    for key, value in parsed["params"].items():
        flat["params." + key] = value
    for index, value in enumerate(parsed["pos"]):
        flat["pos.%d" % index] = value
    return flat


def parse_surge_wg_section(text, section):
    match = re.search(r"(?m)^\[WireGuard " + re.escape(section) +
                      r"\]\s*$", text)
    if not match:
        return {}
    result = {}
    body = text[match.end():]
    for line in body.splitlines():
        if line.strip().startswith("["):
            break
        if not line.strip():
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "peer":
            inner = value
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1]
            peer = {}
            for token in split_top(inner):
                pkey, _, pvalue = token.partition("=")
                peer[pkey.strip()] = strip_quotes(pvalue)
            result["peer"] = peer
        else:
            result[key] = strip_quotes(value)
    return result


def surge_proxy_actual(text, name):
    parsed = parse_ini_proxy(text, name)
    if parsed is None:
        return None
    actual = flatten_ini(parsed)
    if parsed["type"].lower() == "wireguard":
        actual["wg"] = parse_surge_wg_section(
            text, parsed["params"].get("section-name", ""))
    return actual


def parse_loon_peer(value):
    inner = value.strip()
    if inner.startswith("["):
        inner = inner[1:-1]
    if inner.startswith("{"):
        inner = inner[1:-1]
    peer = {}
    for token in split_top(inner):
        key, _, item = token.partition("=")
        peer[key.strip()] = strip_quotes(item)
    return peer


def loon_proxy_actual(text, name):
    parsed = parse_ini_proxy(text, name)
    if parsed is None:
        return None
    actual = flatten_ini(parsed)
    if parsed["type"].lower() == "wireguard":
        params = parsed["params"]
        actual["server"] = None
        actual["port"] = None
        actual["wg"] = params
        actual["peer"] = [parse_loon_peer(params.get("peers", ""))]
    return actual


def parse_quanx(text):
    result = {}
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith((";", "#", "//")):
            continue
        if stripped.startswith("["):
            section = stripped.strip("[]").strip().lower()
            continue
        if section != "server_local":
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", stripped)
        if not match:
            continue
        ptype, rest = match.group(1), match.group(2)
        parts = split_top(rest)
        if not parts or ":" not in parts[0]:
            continue
        host, port = parts[0].rsplit(":", 1)
        params, tag = {}, host
        for token in parts[1:]:
            key, sep, value = token.partition("=")
            if not sep:
                continue
            key = key.strip()
            value = strip_quotes(value)
            if key == "tag":
                tag = value
            else:
                params[key] = value
        result[tag] = {"type": ptype, "server": host.strip(),
                       "port": port.strip(), "params": params}
    return result


def parse_mellow(text):
    result = {}
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("["):
            section = stripped.strip("[]").strip()
            continue
        if section != "Endpoint":
            continue
        parts = split_top(stripped)
        if len(parts) < 3:
            continue
        entry = {"kind": parts[1], "uri": "", "sub": "", "params": {}}
        if parts[1] == "builtin":
            entry["sub"] = parts[2]
            rest = parts[3:]
        else:
            entry["uri"] = parts[2]
            rest = parts[3:]
        for token in rest:
            key, sep, value = token.partition("=")
            if sep:
                entry["params"][key.strip()] = value.strip()
        result[parts[0]] = entry
    return result


def parse_mixed(text):
    raw = text.strip()
    raw += "=" * (-len(raw) % 4)
    decoded = base64.b64decode(raw).decode("utf-8-sig")
    result = {}
    for line in decoded.splitlines():
        line = line.strip()
        if not line or "://" not in line:
            continue
        body, name = line, ""
        if "#" in line:
            body, name = line.rsplit("#", 1)
            name = urllib.parse.unquote(name)
        scheme = body.split("://", 1)[0]
        payload = body.split("://", 1)[1]
        if not name and scheme == "vmess":
            encoded = payload + "=" * (-len(payload) % 4)
            try:
                name = json.loads(base64.b64decode(encoded).decode()).get(
                    "ps", "")
            except Exception:
                name = ""
        elif not name and scheme == "ssr":
            encoded = payload + "=" * (-len(payload) % 4)
            try:
                decoded_ssr = base64.urlsafe_b64decode(encoded).decode()
                query = urllib.parse.parse_qs(
                    decoded_ssr.partition("/?")[2], keep_blank_values=True)
                remarks = query.get("remarks", [""])[0]
                remarks += "=" * (-len(remarks) % 4)
                name = base64.urlsafe_b64decode(remarks).decode()
            except Exception:
                name = ""
        result[name] = {"scheme": scheme, "uri": body}
    return result


def parse_ss_uri(uri):
    body = uri.split("://", 1)[1]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    body = body.rstrip("/")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
    else:
        userinfo, hostport = "", body
    userinfo += "=" * (-len(userinfo) % 4)
    try:
        decoded = base64.urlsafe_b64decode(userinfo).decode()
    except Exception:
        decoded = ""
    method, _, password = decoded.partition(":")
    host, _, port = hostport.rpartition(":")
    return {"method": method, "password": password, "host": host,
            "port": port,
            "query": urllib.parse.parse_qs(query, keep_blank_values=True)}


def b64url_text(value):
    value += "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value).decode()


def decode_ssr_uri(uri):
    payload = uri.split("://", 1)[1]
    payload += "=" * (-len(payload) % 4)
    decoded = base64.urlsafe_b64decode(payload).decode()
    body, _, query = decoded.partition("/?")
    fields = body.split(":")
    parsed_query = urllib.parse.parse_qs(query, keep_blank_values=True)
    # SSR query values (remarks/group/protoparam/obfsparam) are base64url.
    for key in ("remarks", "group", "protoparam", "obfsparam"):
        if key in parsed_query:
            try:
                parsed_query[key] = [b64url_text(item)
                                     for item in parsed_query[key]]
            except Exception:
                pass
    result = {"query": parsed_query}
    if len(fields) >= 6:
        result.update({
            "server": fields[0], "port": fields[1], "protocol": fields[2],
            "method": fields[3], "obfs": fields[4],
            "password": b64url_text(fields[5]),
        })
    return result


# ---------------------------------------------------------------------------
# Generator plumbing
# ---------------------------------------------------------------------------

BASE_INI = ("[General]\nloglevel = notify\n\n[Proxy]\n\n[Proxy Group]\n\n"
            "[Rule]\nFINAL,DIRECT\n")
BASE_QUANX = ("[general]\n\n[policy]\n\n[filter_local]\nfinal, direct\n\n"
              "[server_local]\n")
BASE_MELLOW = ("[Endpoint]\n\n[EndpointGroup]\n\n[Rule]\nFINAL,DIRECT\n")
BASE_CLASH = ("mixed-port: 7890\nmode: rule\nproxies: []\n"
              "proxy-groups: []\nrules:\n  - MATCH,DIRECT\n")
BASE_SINGBOX = '{"outbounds": []}'

# A full Quantumult X profile used as a source: [server_local] must be
# picked up by explodeNamedConfig, the ';' comment line must be ignored,
# and the QX-specific syntax (mieru TLS/reality, ss udp-over-tcp versions,
# hysteria2 gecko/numeric download-bandwidth) must survive a QX -> QX round
# trip.
QX_SOURCE = """# Local servers are listed in [server_local]; only [general] etc. precede it.
[general]
server_check_url=http://www.gstatic.com/generate_204

[policy]
static=QX-Source, direct

[filter_local]
final, direct

[server_local]
;mieru=qx-mieru-commented.example.com:443, username=commented, password=commented, tag=Q-Mieru-Commented
mieru=qx-mieru.example.com:443, username=qx-user, password=qx-pass, fast-open=false, udp-relay=true, udp-over-tcp=true, tag=Q-Mieru
mieru=qx-mieru-tls.example.com:8443, username=qx-tls-user, password=qx-tls-pass, over-tls=true, tls-host=qx-mieru-sni.example.com, tls-verification=true, udp-relay=false, tag=Q-Mieru-TLS
mieru=qx-mieru-reality.example.com:8444, username=qx-real-user, password=qx-real-pass, over-tls=true, tls-host=apple.com, reality-base64-pubkey=k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk, reality-hex-shortid=0123456789abcdef, udp-relay=true, udp-over-tcp=true, tag=Q-Mieru-Reality
shadowsocks=qx-ss.example.com:8388, method=aes-256-gcm, password=qx-ss-pass, udp-relay=true, udp-over-tcp=sp.v1, tag=Q-SS-SpV1
shadowsocks=qx-ss2.example.com:8389, method=chacha20-ietf-poly1305, password=qx-ss2-pass, udp-relay=true, udp-over-tcp=sp.v2, tag=Q-SS-SpV2
shadowsocks=qx-ss3.example.com:8390, method=aes-128-gcm, password=qx-ss3-pass, udp-relay=true, udp-over-tcp=true, tag=Q-SS-Bool
hysteria2=qx-hy2.example.com:8443, password=qx-hy2-pass, gecko-password=qx-gecko-key, tls-host=qx-hy2-sni.example.com, tls-verification=true, udp-relay=true, download-bandwidth=100, tag=Q-Hy2-Gecko
"""

# A Loon profile used as a source: the [Proxy] mieru syntax from
# https://nsloon.app/docs/Node/#mieru must survive a Loon -> Loon round trip.
LOON_SOURCE = """[General]
loglevel = notify

[Proxy]
Mieru-Plain = mieru,mieru.example.com,8443,"alice","your-password"
Mieru-Options = mieru,mieru-options.example.com,8444,"alice,with,comma","pass word",udp=false,block-quic=false,ip-mode=prefer-v4,server-dns="223.5.5.5,https://dns.example.com/dns-query"
Mieru-Pattern = mieru,mieru-pattern.example.com,8445,"alice","your-password",udp=true,traffic-pattern=CCoQARoECAEQAyIKCAMqBjBjYjFmZioECAwQGDIECAEQcA==

[Proxy Group]
Proxy = select,Mieru-Plain,Mieru-Options,Mieru-Pattern

[Rule]
FINAL,DIRECT
"""

PREF_TOML = """version = 1

[common]
api_mode = false
clash_rule_base = "base_clash.yaml"
surge_rule_base = "base_surge.conf"
surfboard_rule_base = "base_surfboard.conf"
loon_rule_base = "base_loon.conf"
quanx_rule_base = "base_quanx.conf"
mellow_rule_base = "base_mellow.conf"
sssub_rule_base = "base_sssub.txt"
singbox_rule_base = "base_singbox.json"

[node_pref]
clash_use_new_field_name = true
clash_proxies_style = "block"
clash_proxy_groups_style = "block"
append_proxy_type = false
udp = true

[ruleset]
enabled = false
overwrite_original_rules = true

[managed_config]
[surge_external_proxy]
[emojis]
[template]
template_path = "."
[server]
[advanced]
"""

ARTIFACTS = [
    ("clash", "clash", "out_clash.yaml", "sub.yaml"),
    ("surge", "surge", "out_surge.conf", "sub.yaml"),
    ("surfboard", "surfboard", "out_surfboard.conf", "sub.yaml"),
    ("loon", "loon", "out_loon.conf", "sub.yaml"),
    ("quanx", "quanx", "out_quanx.conf", "sub.yaml"),
    ("singbox", "singbox", "out_singbox.json", "sub.yaml"),
    ("mellow", "mellow", "out_mellow.conf", "sub.yaml"),
    ("sssub", "sssub", "out_sssub.txt", "sub.yaml"),
    ("mixed", "mixed", "out_mixed.txt", "sub.yaml"),
    ("clash_uri", "clash", "out_clash_uri.yaml", "sub_uri_b64.txt"),
    ("quanx_src", "quanx", "out_quanx_src.conf", "sub_quanx_src.conf"),
    ("loon_src", "loon", "out_loon_src.conf", "sub_loon_src.conf"),
]

# Naive nodes come from a URI list; every target is generated so the
# unsupported ones can be checked for absence and Clash is checked positively.
NAIVE_ARTIFACTS = [
    ("naive_clash", "clash", "out_naive_clash.yaml"),
    ("naive_surge", "surge", "out_naive_surge.conf"),
    ("naive_surfboard", "surfboard", "out_naive_surfboard.conf"),
    ("naive_loon", "loon", "out_naive_loon.conf"),
    ("naive_quanx", "quanx", "out_naive_quanx.conf"),
    ("naive_singbox", "singbox", "out_naive_singbox.json"),
    ("naive_mellow", "mellow", "out_naive_mellow.conf"),
    ("naive_sssub", "sssub", "out_naive_sssub.txt"),
    ("naive_mixed", "mixed", "out_naive_mixed.txt"),
]
ARTIFACTS += [(section, target, path, NAIVE_SUB)
              for section, target, path in NAIVE_ARTIFACTS]

# Naive/ssh/snell nodes recovered from a sing-box JSON config source.
SINGBOX_SRC_ARTIFACTS = [
    ("naive_src_singbox", "singbox", "out_naive_src_singbox.json"),
    ("naive_src_mixed", "mixed", "out_naive_src_mixed.txt"),
    ("singbox_src_clash", "clash", "out_singbox_src_clash.yaml"),
]
ARTIFACTS += [(section, target, path, SINGBOX_SOURCE_NAME)
              for section, target, path in SINGBOX_SRC_ARTIFACTS]

# Naive nodes recovered from a mihomo Clash YAML config source.
NAIVE_CLASH_ARTIFACTS = [
    ("naive_clash_src", "clash", "out_naive_clash_src.yaml"),
    ("naive_clash_src_singbox", "singbox", "out_naive_clash_src_singbox.json"),
]
ARTIFACTS += [(section, target, path, NAIVE_CLASH_SOURCE_NAME)
              for section, target, path in NAIVE_CLASH_ARTIFACTS]

# Tsubasa nodes (mihomo-only outbound) come from a Clash YAML source and from
# tsubasa:// share links; Clash and mixed are the only expressible targets.
TSUBASA_CLASH_SOURCE_NAME = "sub_tsubasa_clash.yaml"
TSUBASA_CLASH_SOURCE = """proxies:
  - name: "P-Tsubasa"
    type: tsubasa
    server: tsubasa.example.com
    port: 15300
    password: "ts-pass-123"
    udp: true
    tfo: true
    paths: 2
    also:
      - "192.0.2.10"
      - "192.0.2.11:15301"
    servers:
      - "backup.example.com:15300"
    keepalive: 15s
    hop: 15m
    mtu: 1452
    window: "340-560"
    policy: padup
    conn-window: 32M
    stream-window: 8M
    stream-send-buffer: 8M
    max-rate: 100M
    tail-repair: false
    reorder: true
    reorder-hold: 40ms
    reorder-depth: 256
    fec: true
    fec-gen: 16
    fec-min: 2
    fec-max: 8
    fec-flush: 25ms
    fec-adapt: 2s
    fec-target: 0.001
    harq: true
    cc: true
    calibrate: false
    calibrate-sizes: [64, 128, 256]
    calibrate-min: 48
    calibrate-max: 1400
    calibrate-repeat: 3
    calibrate-timeout: 600ms
    calibrate-interval: 5m
    pmtu: true
    obfs: true
    obfs-prefix: tls
    autotune: 5m
    rests: false
  - name: "P-Tsubasa-Min"
    type: tsubasa
    server: ts-min.example.com
    port: 15301
    password: "min-pass"
  - name: "P-Tsubasa-QUIC"
    type: tsubasa
    server: ts-quic.example.com
    port: 15302
    password: "quic-pass"
    look: quic
    look-name: www.example.com
    hello: browser
    rests: true
  # cbfc624: port may be omitted when a ports list is given; renew-flows and
  # multi-name look-name are new in the same upstream commit
  - name: "P-Tsubasa-Ports"
    type: tsubasa
    server: ts-ports.example.com
    password: "ports-pass"
    ports: 443,8443-8445
    renew-flows: true
    look: quic
    look-name: www.example.com,www.example.org
"""

TSUBASA_URI_SAMPLES = [
    ("U-Tsubasa",
     "tsubasa://ts%3Apass%40word@tsubasa-uri.example.com:15300"
     "?look=quic&sni=uri-sni.example.com&hello=browser"
     "&also=192.0.2.1,192.0.2.2:15301#U-Tsubasa"),
    ("U-Tsubasa-Obfs",
     "tsubasa://ts-uri-pass@tsubasa-obfs.example.com:15301"
     "?obfs=tls#U-Tsubasa-Obfs"),
    ("U-Tsubasa-IPv6",
     "tsubasa://ts-v6-pass@[2001:db8::1]:15302"
     "?transport=faketcp-auto#U-Tsubasa-IPv6"),
    # legacy transport=tcp + look=tls must remap to look=quic (mihomo converter)
    ("U-Tsubasa-Legacy",
     "tsubasa://legacy-pass@legacy.example.com:15303"
     "?transport=tcp&look=tls&sni=legacy-sni.example.com#U-Tsubasa-Legacy"),
    # rejected by the link rules: relay chain / unknown transport / bad also
    ("U-Tsubasa-Via",
     "tsubasa://via-pass@via.example.com:15304"
     "?via=relay.example.com#U-Tsubasa-Via"),
    ("U-Tsubasa-BadTransport",
     "tsubasa://bt-pass@bt.example.com:15305"
     "?transport=kcp#U-Tsubasa-BadTransport"),
    ("U-Tsubasa-BadAlso",
     "tsubasa://ba-pass@ba.example.com:15306"
     "?also=not-an-ip#U-Tsubasa-BadAlso"),
    # cbfc624 link ports rules: plain non-zero unique numbers, <=8
    ("U-Tsubasa-Ports",
     "tsubasa://ports-pass@ts-ports-uri.example.com:443"
     "?ports=443,8443#U-Tsubasa-Ports"),
    ("U-Tsubasa-BadPorts0",
     "tsubasa://bp0-pass@bp0.example.com:443?ports=0#U-Tsubasa-BadPorts0"),
    ("U-Tsubasa-BadPortsMany",
     "tsubasa://bpm-pass@bpm.example.com:443"
     "?ports=1,2,3,4,5,6,7,8,9#U-Tsubasa-BadPortsMany"),
    ("U-Tsubasa-BadPortsDup",
     "tsubasa://bpd-pass@bpd.example.com:443"
     "?ports=443,443#U-Tsubasa-BadPortsDup"),
    ("U-Tsubasa-BadPortsRange",
     "tsubasa://bpr-pass@bpr.example.com:443"
     "?ports=443-445#U-Tsubasa-BadPortsRange"),
    # review M1/M2: trailing comma (split drops the empty tail segment,
    # unlike Go strings.Split) and atoi overflow wrap into 1..65535
    ("U-Tsubasa-BadPortsTail",
     "tsubasa://bpt-pass@bpt.example.com:443"
     "?ports=443,#U-Tsubasa-BadPortsTail"),
    ("U-Tsubasa-BadPortsHuge",
     "tsubasa://bph-pass@bph.example.com:443"
     "?ports=4294967739#U-Tsubasa-BadPortsHuge"),
    # main host:port must reject atoi-overflowing values too (re-review)
    ("U-Tsubasa-BadPort",
     "tsubasa://bhp-pass@bhp.example.com:4294967739#U-Tsubasa-BadPort"),
]
TSUBASA_SUB = "sub_tsubasa_b64.txt"
TSUBASA_REJECTED = ["U-Tsubasa-Via", "U-Tsubasa-BadTransport",
                    "U-Tsubasa-BadAlso", "U-Tsubasa-BadPorts0",
                    "U-Tsubasa-BadPortsMany", "U-Tsubasa-BadPortsDup",
                    "U-Tsubasa-BadPortsRange", "U-Tsubasa-BadPortsTail",
                    "U-Tsubasa-BadPortsHuge", "U-Tsubasa-BadPort"]
TSUBASA_SAMPLE_NAMES = ([name for name, _ in TSUBASA_URI_SAMPLES] +
                        ["P-Tsubasa", "P-Tsubasa-Min", "P-Tsubasa-QUIC",
                         "P-Tsubasa-Ports"])

TSUBASA_CLASH_ARTIFACTS = [
    ("tsubasa_clash", "clash", "out_tsubasa_clash.yaml"),
    ("tsubasa_surge", "surge", "out_tsubasa_surge.conf"),
    ("tsubasa_surfboard", "surfboard", "out_tsubasa_surfboard.conf"),
    ("tsubasa_loon", "loon", "out_tsubasa_loon.conf"),
    ("tsubasa_quanx", "quanx", "out_tsubasa_quanx.conf"),
    ("tsubasa_singbox", "singbox", "out_tsubasa_singbox.json"),
    ("tsubasa_mellow", "mellow", "out_tsubasa_mellow.conf"),
    ("tsubasa_sssub", "sssub", "out_tsubasa_sssub.txt"),
    ("tsubasa_mixed", "mixed", "out_tsubasa_mixed.txt"),
    ("tsubasa_uri_clash", "clash", "out_tsubasa_uri_clash.yaml"),
    ("tsubasa_uri_mixed", "mixed", "out_tsubasa_uri_mixed.txt"),
]
ARTIFACTS += [(section, target, path,
               TSUBASA_CLASH_SOURCE_NAME if "uri" not in section
               else TSUBASA_SUB)
              for section, target, path in TSUBASA_CLASH_ARTIFACTS]


def write_text(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def read_text(path):
    with open(path, "r", encoding="utf-8-sig") as handle:
        return handle.read()


def setup_workdir(workdir):
    os.makedirs(workdir, exist_ok=True)
    write_text(os.path.join(workdir, "sub.yaml"), SAMPLES_YAML)
    uri_text = "\n".join(link for _, _, link in URI_SAMPLES) + "\n"
    write_text(os.path.join(workdir, "sub_uri_b64.txt"),
               base64.b64encode(uri_text.encode()).decode())
    naive_text = "\n".join(link for _, link in NAIVE_URI_SAMPLES) + "\n"
    write_text(os.path.join(workdir, NAIVE_SUB),
               base64.b64encode(naive_text.encode()).decode())
    write_text(os.path.join(workdir, SINGBOX_SOURCE_NAME), SINGBOX_SOURCE)
    write_text(os.path.join(workdir, NAIVE_CLASH_SOURCE_NAME),
               NAIVE_CLASH_SOURCE)
    tsubasa_text = "\n".join(link for _, link in TSUBASA_URI_SAMPLES) + "\n"
    write_text(os.path.join(workdir, TSUBASA_SUB),
               base64.b64encode(tsubasa_text.encode()).decode())
    write_text(os.path.join(workdir, TSUBASA_CLASH_SOURCE_NAME),
               TSUBASA_CLASH_SOURCE)
    write_text(os.path.join(workdir, "sub_quanx_src.conf"), QX_SOURCE)
    write_text(os.path.join(workdir, "sub_loon_src.conf"), LOON_SOURCE)
    write_text(os.path.join(workdir, "pref.toml"), PREF_TOML)
    write_text(os.path.join(workdir, "base_clash.yaml"), BASE_CLASH)
    for name in ("base_surge.conf", "base_surfboard.conf", "base_loon.conf"):
        write_text(os.path.join(workdir, name), BASE_INI)
    write_text(os.path.join(workdir, "base_quanx.conf"), BASE_QUANX)
    write_text(os.path.join(workdir, "base_mellow.conf"), BASE_MELLOW)
    write_text(os.path.join(workdir, "base_sssub.txt"), "")
    write_text(os.path.join(workdir, "base_singbox.json"), BASE_SINGBOX)
    sections = []
    for section, target, path, source in ARTIFACTS:
        sections.append("[%s]\npath=%s\ntarget=%s\nurl=%s\n" % (
            section, path, target, source))
    write_text(os.path.join(workdir, "generate.ini"), "\n".join(sections))


def run_generator(workdir, binary):
    result = subprocess.run(
        [binary, "-f", os.path.join(workdir, "pref.toml"), "-g"],
        cwd=workdir, capture_output=True, text=True, timeout=180)
    log = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError("generator exited with %d\n%s" %
                           (result.returncode, log[-4000:]))
    return log


# ---------------------------------------------------------------------------
# Clash checks
# ---------------------------------------------------------------------------

def check_clash(proxies, uri_proxies):
    print("\n[clash] Clash / mihomo field export")

    expected = {
        "P-SS": {"server": "ss.example.com", "port": "8388", "type": "ss",
                 "cipher": "aes-256-gcm", "password": "ss-pass-123",
                 "plugin": "obfs", "plugin-opts.mode": "http",
                 "plugin-opts.host": "obfs.example.com", "udp": True},
        "P-SS-Basic": {"cipher": "chacha20-ietf-poly1305",
                       "password": "ss-basic-pass", "udp": True},
        "P-SSR": {"type": "ssr", "cipher": "aes-256-cfb",
                  "password": "ssr-pass-456", "protocol": "auth_chain_a",
                  "protocol-param": "9555:user",
                  "obfs": "tls1.2_ticket_auth",
                  "obfs-param": "download.example.com", "udp": True},
        "P-SSR-Plain": {"protocol": "origin", "obfs": "plain",
                        "cipher": "aes-128-cfb",
                        "password": "ssr-plain-pass"},
        "P-VMess": {"type": "vmess",
                    "uuid": "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                    "alterId": "0", "cipher": "auto", "tls": True,
                    "servername": "vm-sni.example.com",
                    "client-fingerprint": "chrome", "udp": True,
                    "network": "ws", "ws-opts.path": "/vm-ws",
                    "ws-opts.headers.Host": "vm-ws.example.com",
                    "alpn": ["h2", "http/1.1"]},
        "P-VLESS": {"uuid": "52396e06-041a-4cc2-be5c-8525eb457809",
                    "tls": True, "servername": "vless-sni.example.com",
                    "flow": "xtls-rprx-vision", "network": "tcp",
                    "reality-opts.public-key":
                        "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                    "reality-opts.short-id": "0123456789abcdef",
                    "udp": True, "skip-cert-verify": True},
        "P-VLESS-WS": {"uuid": "6b1f3c2a-9d4e-4f7b-8a2c-3e5d7f9b1a2c",
                       "tls": True, "servername": "vlessws-sni.example.com",
                       "network": "ws", "ws-opts.path": "/vl-ws",
                       "ws-opts.headers.Host": "vl-ws.example.com",
                       "alpn": ["h2", "http/1.1"],
                       "client-fingerprint": "chrome", "udp": True},
        "P-VLESS-RealityWS": {
            "uuid": "9c8b7a65-4321-4def-80ab-cd12ef345678",
            "tls": True, "servername": "vlessrws-sni.example.com",
            "network": "ws", "ws-opts.path": "/vr-ws",
            "udp": True,
            "flow": None},
        "P-VLESS-RealityXHTTP": {
            "uuid": "7d2f9c81-5b3a-4e6e-9c1d-2f8e6a4b0c3d",
            "tls": True, "servername": "vlessrxh-sni.example.com",
            "network": "xhttp", "xhttp-opts.path": "/rxh",
            "xhttp-opts.mode": "packet-up",
            "client-fingerprint": "chrome",
            "skip-cert-verify": True, "udp": True,
            "flow": None},
        "P-Trojan": {"type": "trojan", "password": "trojan-pass-789",
                     "sni": "trojan-sni.example.com", "network": "ws",
                     "ws-opts.path": "/tr-ws",
                     "ws-opts.headers.Host": "tr-ws.example.com",
                     "alpn": ["http/1.1"], "udp": True, "tls": True},
        "P-Hysteria": {"type": "hysteria", "protocol": "udp",
                       "up": "20 Mbps", "down": "100 Mbps",
                       "auth-str": "hy-auth", "obfs": "xplus",
                       "sni": "hy-sni.example.com", "alpn": ["h3"],
                       "skip-cert-verify": True},
        "P-Hysteria2": {"type": "hysteria2", "password": "hy2-pass",
                        "up": "30 Mbps", "down": "150 Mbps",
                        "obfs": "salamander",
                        "obfs-password": "hy2-obfs",
                        "sni": "hy2-sni.example.com", "alpn": ["h3"],
                        "skip-cert-verify": True},
        "P-Hysteria2-Gecko": {"type": "hysteria2",
                              "password": "hy2-gecko-pass",
                              "up": "20 Mbps", "down": "100 Mbps",
                              "obfs": "gecko",
                              "obfs-password": "hy2-gecko-obfs",
                              "sni": "hy2-gecko-sni.example.com"},
        "P-TUIC": {"type": "tuic",
                   "uuid": "7d3a5c2e-1b4f-4a6d-9c8e-2f5b7a9d1c3e",
                   "password": "tuic-pass", "alpn": ["h3"],
                   "udp-relay-mode": "native",
                   "congestion-controller": "bbr",
                   "sni": "tuic-sni.example.com", "reduce-rtt": True,
                   "skip-cert-verify": True},
        "P-Snell": {"type": "snell", "psk": "snell-psk", "version": "4",
                    "obfs-opts.mode": "http",
                    "obfs-opts.host": "snell-obfs.example.com"},
        "P-SOCKS": {"type": "socks5", "username": "socks-user",
                    "password": "socks-pass", "udp": True},
        "P-HTTP": {"type": "http", "username": "http-user",
                   "password": "http-pass", "tls": True,
                   "sni": "http-sni.example.com", "skip-cert-verify": True},
        "P-HTTP-Plain": {"type": "http", "username": "http-plain-user",
                         "password": "http-plain-pass", "tls": "false"},
        "P-WG": {"type": "wireguard", "server": "wg.example.com",
                 "port": "51820",
                 "public-key": "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                 "private-key":
                     "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
                 "ip": "172.16.0.2", "ipv6": "fd01::2",
                 "pre-shared-key":
                     "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",
                 "mtu": "1280", "allowed-ips": "0.0.0.0/0, ::/0",
                 "persistent-keepalive": "45", "udp": True},
        "P-WG-Alias": {"type": "wireguard", "server": "wg-alias.example.com",
                       "port": "51821",
                       "pre-shared-key": "YWxpYXMtcHNr",
                       "persistent-keepalive": "30",
                       "public-key": "cHVibGljLWtleS1hbGlhcw==",
                       "private-key": "cHJpdmF0ZS1rZXktYWxpYXM=",
                       "mtu": "1420", "udp": True},
        "P-AnyTLS": {"type": "anytls", "password": "anytls-pass",
                     "sni": "anytls-sni.example.com",
                     "skip-cert-verify": True, "udp": True},
        "P-Mieru": {"type": "mieru", "server": "mieru.example.com",
                    "port": "8964", "username": "mieru-user",
                    "password": "mieru-pass",
                    "transport": "TCP",
                    "multiplexing": "MULTIPLEXING_LOW"},
        "P-Mieru-PortRange": {"type": "mieru",
                              "server": "mieru-range.example.com",
                              "port": None,
                              "port-range": "9000-9999",
                              "username": "mieru-range-user",
                              "password": "mieru-range-pass",
                              "transport": "UDP",
                              "multiplexing": "MULTIPLEXING_HIGH",
                              "handshake-mode": "NO_WAIT",
                              "traffic-pattern": "mieru pattern"},
        "P-Sudoku": {"type": "sudoku", "server": "sudoku.example.com",
                     "port": "8443", "key": "sudoku-user-key",
                     "aead-method": "chacha20-poly1305",
                     "padding-min": "10", "padding-max": "20",
                     "table-type": "prefer_ascii",
                     "enable-pure-downlink": True,
                     "custom-table": "custom table",
                     "custom-tables": ["table one", "table two"],
                     "handshake-timeout": "5",
                     "multiplex": "mux",
                     "httpmask.disable": False,
                     "httpmask.mode": "stream",
                     "httpmask.tls": True,
                     "httpmask.host": "mask.example.com",
                     "httpmask.path-root": "/root",
                     "httpmask.multiplex": "mux"},
        "P-Sudoku-V2": {"type": "sudoku",
                        "server": "sudoku-v2.example.com",
                        "port": "8444", "key": "sudoku-v2-user-key",
                        "server-key": "sudoku-v2-server-key",
                        "padding-rate": "0.25",
                        "table-type": "prefer_entropy",
                        "udp-mode": "force", "conns": "4",
                        "aead-method": None,
                        "padding-min": None, "padding-max": None,
                        "multiplex": None,
                        "httpmask.disable": True,
                        "httpmask.tls": True,
                        "httpmask.host": "v2-mask.example.com",
                        "httpmask.mode": None,
                        "httpmask.path-root": None,
                        "httpmask.multiplex": None},
    }
    all_samples = [name for names in YAML_SAMPLES.values() for name in names]
    for sample in all_samples:
        actual = proxies.get(sample)
        if actual is None:
            check(False, "clash: sample %s missing" % sample,
                  _proto_of(sample), "clash")
            continue
        expect_fields(actual, expected[sample], "clash", _proto_of(sample),
                      sample)

    # B1: ws Host must survive reality-opts parsing.
    actual = proxies.get("P-VLESS-RealityWS") or {}
    check_bug(dget(actual, "ws-opts.headers.Host") == "vr-ws.example.com",
              "clash/VLESS P-VLESS-RealityWS: ws Host preserved with "
              "reality-opts (got %r)" %
              (None if dget(actual, "ws-opts.headers.Host") is _MISSING
               else dget(actual, "ws-opts.headers.Host")),
              "VLESS", "clash", "B1")

    # B14: VLESS reality-opts must survive every transport, not just tcp.
    reality_common = {
        "reality-opts.public-key":
            "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
        "reality-opts.short-id": "0123456789abcdef",
    }
    reality_by_sample = {
        "P-VLESS-RealityWS": reality_common,
        "P-VLESS-RealityXHTTP": dict(
            reality_common,
            **{"reality-opts.support-x25519mlkem768": True}),
    }
    for sample, fields in reality_by_sample.items():
        node = proxies.get(sample) or {}
        for field, want in fields.items():
            got = dget(node, field)
            check_bug(
                values_equal(got, want),
                "clash/VLESS %s: %s exported (got %r)" % (
                    sample, field, None if got is _MISSING else got),
                "VLESS", "clash", "B14")

    # B13 note: the exporter emits both mihomo spellings for the PSK.
    wg = proxies.get("P-WG") or {}
    check("preshared-key" in wg or "pre-shared-key" in wg,
          "clash/WireGuard: pre-shared key present", "WireGuard", "clash")

    print("  -- share links --")
    uri_expected = {
        "U-SS": {"server": "ss-uri.example.com", "port": "8388",
                 "type": "ss", "cipher": "aes-256-gcm",
                 "password": "uri-ss-pass", "plugin": "obfs",
                 "plugin-opts.mode": "http",
                 "plugin-opts.host": "obfs-uri.example.com", "udp": True},
        "U-SSR": {"type": "ssr", "cipher": "aes-256-cfb",
                  "password": "ssr-uri-pass", "protocol": "auth_chain_a",
                  "protocol-param": "9555:uri",
                  "obfs": "tls1.2_ticket_auth",
                  "obfs-param": "download.uri.example.com"},
        "U-VMess": {"type": "vmess",
                    "uuid": "11111111-2222-4333-8444-555555555555",
                    "cipher": "auto", "tls": True,
                    "servername": "vm-uri-sni.example.com", "network": "ws",
                    "ws-opts.path": "/uri-ws",
                    "ws-opts.headers.Host": "vm-uri-ws.example.com",
                    "udp": True},
        "U-VLESS": {"uuid": "66666666-7777-4888-9999-aaaaaaaaaaaa",
                    "tls": True, "servername": "vless-uri-sni.example.com",
                    "network": "ws", "ws-opts.path": "/uri-ws",
                    "ws-opts.headers.Host": "vless-uri-ws.example.com",
                    "client-fingerprint": "chrome", "udp": True},
        "U-Trojan": {"type": "trojan", "password": "trojan-uri-pass",
                     "sni": "trojan-uri-sni.example.com", "network": "ws",
                     "ws-opts.path": "/uri-ws",
                     "ws-opts.headers.Host": "trojan-uri-ws.example.com",
                     "udp": True},
        "U-Hysteria": {"type": "hysteria", "up": "20 Mbps",
                       "down": "100 Mbps", "auth": "hy-uri-auth",
                       "obfs": "xplus", "sni": "hy-uri-sni.example.com",
                       "alpn": ["h3"]},
        "U-Hysteria2": {"type": "hysteria2", "password": "hy2-uri-pass",
                        "up": "30", "down": "150", "obfs": "salamander",
                        "obfs-password": "hy2-uri-obfs",
                        "sni": "hy2-uri-sni.example.com", "alpn": ["h3"]},
        "U-TUIC": {"server": "tuic-uri.example.com", "port": "10443",
                   "alpn": ["h3"], "udp-relay-mode": "native",
                   "congestion-controller": "bbr",
                   "sni": "tuic-uri-sni.example.com", "reduce-rtt": True},
        "U-AnyTLS": {"type": "anytls", "password": "anytls-uri-pass",
                     "sni": "anytls-uri-sni.example.com",
                     "skip-cert-verify": True},
        "U-SOCKS": {"type": "socks5", "username": "socks-uri-user",
                    "password": "socks-uri-pass"},
        "U-WG": {"type": "wireguard", "server": "wg-uri.example.com",
                 "port": "51820",
                 "public-key": "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                 "mtu": "1280", "persistent-keepalive": "45", "udp": True},
        "U-Sudoku": {"type": "sudoku", "server": "sudoku-uri.example.com",
                     "port": "8443", "key": "sudoku-uri-key",
                     "aead-method": "chacha20-poly1305",
                     "padding-min": "5", "padding-max": "9",
                     "table-type": "prefer_ascii",
                     "multiplex": "mux-uri",
                     "httpmask.disable": False,
                     "httpmask.mode": "stream",
                     "httpmask.tls": True,
                     "httpmask.host": "mask-uri.example.com",
                     "httpmask.path-root": "/uri-root",
                     "httpmask.multiplex": "mux-uri"},
        "U-Sudoku-V2": {"type": "sudoku",
                        "server": "sudoku-v2-uri.example.com",
                        "port": "8444", "key": "sudoku-v2-uri-key",
                        "server-key": "sudoku-v2-server-key",
                        "padding-rate": "0.5", "udp-mode": "off",
                        "conns": "3", "table-type": "prefer_entropy",
                        "multiplex": None,
                        "httpmask.disable": None,
                        "httpmask.tls": True,
                        "httpmask.host": "hm-uri.example.com",
                        "httpmask.mode": None,
                        "httpmask.path-root": None,
                        "httpmask.multiplex": None},
    }
    uri_proto = {name: proto for proto, name, _ in URI_SAMPLES}
    for sample, fields in uri_expected.items():
        actual = uri_proxies.get(sample)
        if actual is None:
            check(False, "clash(uri): sample %s missing" % sample,
                  uri_proto[sample], "clash")
            continue
        expect_fields(actual, fields, "clash(uri)", uri_proto[sample], sample)

    # v2rayN encodes the TLS client fingerprint as "fp"; mihomo accepts the
    # legacy "fingerprint" spelling as well as "client-fingerprint".
    actual = uri_proxies.get("U-VMess") or {}
    got = dget(actual, "client-fingerprint")
    if got is _MISSING:
        got = dget(actual, "fingerprint")
    check(got == "chrome",
          "clash(uri)/VMess U-VMess: fp exported as client fingerprint "
          "(got %r)" % (None if got is _MISSING else got),
          "VMess", "clash")

    # B11: ALPN query values must be decoded and split.
    for sample, proto in (("U-VLESS", "VLESS"), ("U-Trojan", "Trojan"),
                          ("U-VMess", "VMess")):
        actual = uri_proxies.get(sample) or {}
        got = dget(actual, "alpn")
        want = ["h2", "http/1.1"] if proto != "Trojan" else ["http/1.1"]
        check_bug(values_equal(got, want),
                  "clash(uri)/%s %s: alpn decoded and split (got %r)" %
                  (proto, sample, None if got is _MISSING else got),
                  proto, "clash", "B11")

    # B10: TUIC authority must yield uuid:password.
    actual = uri_proxies.get("U-TUIC") or {}
    uuid = dget(actual, "uuid")
    password = dget(actual, "password")
    # Never echo the password value itself into stdout.
    check_bug(uuid == "77777777-8888-4999-aaaa-bbbbbbbbbbbb" and
              password == "tuic-uri-pass",
              "clash(uri)/TUIC U-TUIC: uuid/password parsed from authority "
              "(uuid=%r)" % (None if uuid is _MISSING else uuid),
              "TUIC", "clash", "B10")

    # B12: WireGuard query values must be URL decoded.
    actual = uri_proxies.get("U-WG") or {}
    checks = [
        ("private-key",
         "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E="),
        ("pre-shared-key",
         "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE="),
    ]
    for field, want in checks:
        got = dget(actual, field)
        check_bug(got == want,
                  "clash(uri)/WireGuard U-WG: %s URL decoded (got %r)" %
                  (field, None if got is _MISSING else got),
                  "WireGuard", "clash", "B12")
    for field, want in (("ipv6", "fd02::2"),
                        ("allowed-ips", "0.0.0.0/0, ::/0")):
        got = dget(actual, field)
        check_bug(got == want,
                  "clash(uri)/WireGuard U-WG: %s URL decoded (got %r)" %
                  (field, None if got is _MISSING else got),
                  "WireGuard", "clash", "B12")


def _proto_of(sample):
    for proto, names in YAML_SAMPLES.items():
        if sample in names:
            return proto
    return "SS"


# ---------------------------------------------------------------------------
# Surge / Surfboard checks
# ---------------------------------------------------------------------------

def check_surge(text, variant):
    target = variant
    print("\n[%s] Surge-dialect field export" % target)

    sample_names = [name for names in YAML_SAMPLES.values() for name in names]
    actuals = {name: surge_proxy_actual(text, name) for name in sample_names}

    if variant == "surge":
        expected = {
            "P-SS": {"type": "ss", "server": "ss.example.com",
                     "port": "8388", "params.encrypt-method": "aes-256-gcm",
                     "params.password": "ss-pass-123", "params.obfs": "http",
                     "params.obfs-host": "obfs.example.com",
                     "params.udp-relay": True},
            "P-SS-Basic": {"params.encrypt-method": "chacha20-ietf-poly1305",
                           "params.password": "ss-basic-pass",
                           "params.udp-relay": True},
            "P-VMess": {"type": "vmess", "params.username":
                            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                        "params.ws": True, "params.ws-path": "/vm-ws",
                        "params.ws-headers": "Host:vm-ws.example.com",
                        "params.tls": True, "params.sni": "vm-sni.example.com",
                        "params.vmess-aead": True,
                        "params.client-fingerprint": "chromium-155"},
            "P-VLESS": {"type": "vless", "params.username":
                            "52396e06-041a-4cc2-be5c-8525eb457809",
                        "params.reality-public-key":
                            "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                        "params.reality-short-id": "0123456789abcdef",
                        "params.flow": "xtls-rprx-vision",
                        "params.sni": "vless-sni.example.com",
                        "params.udp-relay": True},
            "P-VLESS-WS": {"type": "vless", "params.ws": True,
                           "params.ws-path": "/vl-ws",
                           "params.ws-headers": "Host:vl-ws.example.com",
                           "params.tls": True,
                           "params.sni": "vlessws-sni.example.com",
                           "params.alpn": "h2,http/1.1",
                           "params.skip-cert-verify": True,
                           "params.client-fingerprint": "chromium-155",
                           "params.udp-relay": True},
            "P-VLESS-RealityWS": {
                "type": "vless", "params.ws": True,
                "params.ws-path": "/vr-ws",
                "params.reality-public-key":
                    "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                "params.reality-short-id": "0123456789abcdef",
                "params.sni": "vlessrws-sni.example.com",
                "params.udp-relay": True},
            "P-Trojan": {"type": "trojan", "params.password":
                             "trojan-pass-789",
                         "params.sni": "trojan-sni.example.com",
                         "params.ws": True, "params.ws-path": "/tr-ws",
                         "params.ws-headers": "Host:tr-ws.example.com",
                         "params.skip-cert-verify": True,
                         "params.udp-relay": True},
            "P-Hysteria2": {"type": "hysteria2",
                            "params.password": "hy2-pass",
                            "params.download-bandwidth": "150",
                            "params.salamander-password": "hy2-obfs",
                            "params.sni": "hy2-sni.example.com",
                            "params.skip-cert-verify": True},
            "P-TUIC": {"type": "tuic-v5", "params.password": "tuic-pass",
                       "params.uuid":
                           "7d3a5c2e-1b4f-4a6d-9c8e-2f5b7a9d1c3e",
                       "params.sni": "tuic-sni.example.com",
                       "params.alpn": "h3",
                       "params.congestion-controller": "bbr",
                       "params.skip-cert-verify": True},
            "P-Snell": {"type": "snell", "params.psk": "snell-psk",
                        "params.version": "4", "params.obfs": "http",
                        "params.obfs-host": "snell-obfs.example.com"},
            "P-SOCKS": {"type": "socks5", "params.username": "socks-user",
                        "params.password": "socks-pass",
                        "params.udp-relay": True},
            "P-HTTP": {"type": "https", "params.username": "http-user",
                       "params.password": "http-pass"},
            "P-HTTP-Plain": {"type": "http",
                             "params.username": "http-plain-user",
                             "params.password": "http-plain-pass"},
            "P-WG": {"type": "wireguard",
                     "wg.private-key":
                         "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
                     "wg.self-ip": "172.16.0.2",
                     "wg.self-ip-v6": "fd01::2", "wg.mtu": "1280",
                     "wg.peer.public-key":
                         "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                     "wg.peer.endpoint": "wg.example.com:51820",
                     "wg.peer.preshared-key":
                         "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",
                     "wg.peer.allowed-ips": "0.0.0.0/0, ::/0",
                     "wg.peer.keepalive": "45"},
            "P-WG-Alias": {"type": "wireguard",
                           "wg.private-key": "cHJpdmF0ZS1rZXktYWxpYXM=",
                           "wg.self-ip": "172.16.0.3",
                           "wg.self-ip-v6": "fd01::3",
                           "wg.mtu": "1420",
                           "wg.peer.public-key":
                               "cHVibGljLWtleS1hbGlhcw==",
                           "wg.peer.endpoint":
                               "wg-alias.example.com:51821",
                           "wg.peer.preshared-key": "YWxpYXMtcHNr",
                           "wg.peer.keepalive": "30"},
        }
    else:
        expected = {
            "P-SS": {"type": "ss", "params.encrypt-method": "aes-256-gcm",
                     "params.password": "ss-pass-123",
                     "params.obfs": "http",
                     "params.obfs-host": "obfs.example.com",
                     "params.udp-relay": True},
            "P-SS-Basic": {"params.encrypt-method": "chacha20-ietf-poly1305",
                           "params.password": "ss-basic-pass",
                           "params.udp-relay": True},
            "P-VMess": {"type": "vmess", "params.username":
                            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                        "params.ws": True, "params.ws-path": "/vm-ws",
                        "params.ws-headers": "Host:vm-ws.example.com",
                        "params.tls": True, "params.sni": "vm-sni.example.com",
                        "params.vmess-aead": True,
                        "params.client-fingerprint": "chromium-155"},
            "P-VLESS": {"type": "vless", "params.username":
                            "52396e06-041a-4cc2-be5c-8525eb457809",
                        "params.reality-public-key":
                            "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                        "params.reality-short-id": "0123456789abcdef",
                        "params.flow": "xtls-rprx-vision",
                        "params.sni": "vless-sni.example.com",
                        "params.udp-relay": True},
            "P-VLESS-WS": {"type": "vless", "params.ws": True,
                           "params.ws-path": "/vl-ws",
                           "params.ws-headers": "Host:vl-ws.example.com",
                           "params.tls": True,
                           "params.sni": "vlessws-sni.example.com",
                           "params.alpn": "h2,http/1.1",
                           "params.skip-cert-verify": True,
                           "params.client-fingerprint": "chromium-155",
                           "params.udp-relay": True},
            "P-VLESS-RealityWS": {
                "type": "vless", "params.ws": True,
                "params.ws-path": "/vr-ws",
                "params.reality-public-key":
                    "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                "params.reality-short-id": "0123456789abcdef",
                "params.sni": "vlessrws-sni.example.com",
                "params.udp-relay": True},
            "P-Trojan": {"type": "trojan", "params.password":
                             "trojan-pass-789",
                         "params.sni": "trojan-sni.example.com",
                         "params.ws": True, "params.ws-path": "/tr-ws",
                         "params.ws-headers": "Host:tr-ws.example.com",
                         "params.skip-cert-verify": True,
                         "params.udp-relay": True},
            "P-Hysteria2": {"type": "hysteria2",
                            "params.password": "hy2-pass",
                            "params.download-bandwidth": "150",
                            "params.salamander-password": "hy2-obfs",
                            "params.sni": "hy2-sni.example.com",
                            "params.skip-cert-verify": True},
            "P-TUIC": {"type": "tuic-v5", "params.password": "tuic-pass",
                       "params.uuid":
                           "7d3a5c2e-1b4f-4a6d-9c8e-2f5b7a9d1c3e",
                       "params.sni": "tuic-sni.example.com",
                       "params.alpn": "h3",
                       "params.congestion-controller": "bbr",
                       "params.skip-cert-verify": True},
            "P-Snell": {"type": "snell", "params.psk": "snell-psk",
                        "params.version": "4", "params.obfs": "http",
                        "params.obfs-host": "snell-obfs.example.com"},
            "P-SOCKS": {"type": "socks5", "server": "socks.example.com",
                        "port": "1080", "pos.0": "socks-user",
                        "pos.1": "socks-pass", "params.udp-relay": True},
            "P-HTTP": {"type": "https", "pos.0": "http-user",
                       "pos.1": "http-pass",
                       "params.sni": "http-sni.example.com",
                       "params.skip-cert-verify": True},
            "P-HTTP-Plain": {"type": "http", "pos.0": "http-plain-user",
                             "pos.1": "http-plain-pass"},
            "P-WG": {"type": "wireguard",
                     "wg.private-key":
                         "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
                     "wg.self-ip": "172.16.0.2",
                     "wg.self-ip-v6": "fd01::2", "wg.mtu": "1280",
                     "wg.peer.public-key":
                         "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                     "wg.peer.endpoint": "wg.example.com:51820",
                     "wg.peer.preshared-key":
                         "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",
                     "wg.peer.allowed-ips": "0.0.0.0/0, ::/0",
                     "wg.peer.keepalive": "45"},
            "P-WG-Alias": {"type": "wireguard",
                           "wg.private-key": "cHJpdmF0ZS1rZXktYWxpYXM=",
                           "wg.self-ip": "172.16.0.3",
                           "wg.self-ip-v6": "fd01::3",
                           "wg.mtu": "1420",
                           "wg.peer.public-key":
                               "cHVibGljLWtleS1hbGlhcw==",
                           "wg.peer.endpoint":
                               "wg-alias.example.com:51821",
                           "wg.peer.preshared-key": "YWxpYXMtcHNr",
                           "wg.peer.keepalive": "30"},
        }

    for sample, fields in expected.items():
        actual = actuals.get(sample)
        if actual is None:
            check(False, "%s: sample %s missing" % (target, sample),
                  _proto_of(sample), target)
            continue
        expect_fields(actual, fields, target, _proto_of(sample), sample)

    # B1 on VMess/vless ws host.
    for sample in ("P-VLESS-RealityWS",):
        actual = actuals.get(sample) or {}
        key = "params.ws-headers"
        got = dget(actual, key)
        check_bug(got == "Host:vr-ws.example.com",
                  "%s/%s %s: ws Host preserved with reality-opts (got %r)" %
                  (target, _proto_of(sample), sample,
                   None if got is _MISSING else got),
                  "VLESS", target, "B1")

    # AnyTLS password is emitted positionally by both dialects.
    anytls = actuals.get("P-AnyTLS")
    if anytls is None:
        check(False, "%s: sample P-AnyTLS missing" % target,
              "AnyTLS", target)
    else:
        got = dget(anytls, "pos.0")
        if got is _MISSING:
            got = dget(anytls, "params.password")
        check(got == "anytls-pass",
              "%s/AnyTLS P-AnyTLS: password exported (got %r)" %
              (target, None if got is _MISSING else got), "AnyTLS", target)
        check(dget(anytls, "type") == "anytls",
              "%s/AnyTLS P-AnyTLS: type anytls" % target, "AnyTLS", target)

    # Surge/Surfboard accept only auto/apple-26/chromium-155/none as client
    # fingerprints; unsupported profiles such as firefox must fall back to auto.
    smux = surge_proxy_actual(text, "P-VMess-Smux") or {}
    got = dget(smux, "params.client-fingerprint")
    check(got == "auto",
          "%s/VMess P-VMess-Smux: unsupported client fingerprint falls back "
          "to auto (got %r)" % (target, None if got is _MISSING else got),
          "VMess", target)

    if variant == "surge":
        # B8: tls=true must switch the type keyword to https.
        actual = actuals.get("P-HTTP") or {}
        got = dget(actual, "type")
        check_bug(got == "https",
                  "surge/HTTP P-HTTP: tls=true exported as https (got %r)" %
                  (None if got is _MISSING else got),
                  "HTTP", "surge", "B8")

        # SSR has no Surge export without an external SSR binary.
        for sample in YAML_SAMPLES["SSR"] + YAML_SAMPLES["Hysteria"]:
            check_absent([sample], text, _proto_of(sample), "surge")


# ---------------------------------------------------------------------------
# Loon checks
# ---------------------------------------------------------------------------

def check_loon(text):
    print("\n[loon] Loon field export")
    sample_names = [name for names in YAML_SAMPLES.values() for name in names]
    actuals = {name: loon_proxy_actual(text, name) for name in sample_names}

    expected = {
        "P-SS": {"type": "Shadowsocks", "server": "ss.example.com",
                 "port": "8388", "pos.0": "aes-256-gcm",
                 "pos.1": "ss-pass-123", "params.obfs-name": "http",
                 "params.obfs-host": "obfs.example.com",
                 "params.udp": True},
        "P-SS-Basic": {"type": "Shadowsocks",
                       "pos.0": "chacha20-ietf-poly1305",
                       "pos.1": "ss-basic-pass", "params.udp": True},
        "P-SSR": {"type": "ShadowsocksR", "pos.0": "aes-256-cfb",
                  "pos.1": "ssr-pass-456",
                  "params.protocol": "auth_chain_a",
                  "params.protocol-param": "9555:user",
                  "params.obfs": "tls1.2_ticket_auth",
                  "params.obfs-param": "download.example.com",
                  "params.udp": True},
        "P-SSR-Plain": {"type": "ShadowsocksR", "pos.0": "aes-128-cfb",
                        "pos.1": "ssr-plain-pass",
                        "params.protocol": "origin",
                        "params.protocol-param": "",
                        "params.obfs": "plain", "params.obfs-param": "",
                        "params.udp": False},
        "P-VMess": {"type": "VMess", "pos.0": "auto",
                    "pos.1": "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                    "params.over-tls": True,
                    "params.sni": "vm-sni.example.com",
                    "params.alterId": "0", "params.transport": "ws",
                    "params.path": "/vm-ws",
                    "params.host": "vm-ws.example.com",
                    "params.skip-cert-verify": True,
                    "params.tls-profile": "chrome",
                    "params.alpn": "h2,http/1.1", "params.udp": True},
        "P-VLESS": {"type": "VLESS", "pos.0":
                        "52396e06-041a-4cc2-be5c-8525eb457809",
                    "params.transport": "tcp",
                    "params.flow": "xtls-rprx-vision",
                    "params.public-key":
                        "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                    "params.short-id": "0123456789abcdef",
                    "params.udp": True, "params.over-tls": True,
                    "params.sni": "vless-sni.example.com",
                    "params.skip-cert-verify": True},
        "P-VLESS-WS": {"type": "VLESS", "pos.0":
                           "6b1f3c2a-9d4e-4f7b-8a2c-3e5d7f9b1a2c",
                       "params.transport": "ws",
                       "params.path": "/vl-ws",
                       "params.host": "vl-ws.example.com",
                       "params.over-tls": True,
                       "params.sni": "vlessws-sni.example.com",
                       "params.udp": True,
                       "params.skip-cert-verify": True,
                       "params.tls-profile": "chrome",
                       "params.alpn": "h2,http/1.1"},
        "P-VLESS-RealityWS": {
            "type": "VLESS", "pos.0":
                "9c8b7a65-4321-4def-80ab-cd12ef345678",
            "params.transport": "ws", "params.path": "/vr-ws",
            "params.udp": True, "params.over-tls": True,
            "params.sni": "vlessrws-sni.example.com",
            "params.skip-cert-verify": True},
        "P-Trojan": {"type": "Trojan", "pos.0": "trojan-pass-789",
                     "params.sni": "trojan-sni.example.com",
                     "params.transport": "ws", "params.path": "/tr-ws",
                     "params.host": "tr-ws.example.com",
                     "params.skip-cert-verify": True,
                     "params.alpn": "http/1.1", "params.udp": True},
        "P-Hysteria2": {"type": "Hysteria2", "pos.0": "hy2-pass",
                        "params.skip-cert-verify": True,
                        "params.sni": "hy2-sni.example.com",
                        "params.alpn": "h3",
                        "params.salamander-password": "hy2-obfs",
                        "params.download-bandwidth": "150 Mbps"},
        "P-Snell": {"type": "Snell", "pos.0": "snell-psk",
                    "params.version": "4", "params.obfs": "http",
                    "params.obfs-host": "snell-obfs.example.com"},
        "P-SOCKS": {"type": "socks5", "pos.0": "socks-user",
                    "pos.1": "socks-pass", "params.over-tls": False,
                    "params.udp": True},
        "P-HTTP": {"type": "https", "pos.0": "http-user",
                   "pos.1": "http-pass",
                   "params.sni": "http-sni.example.com",
                   "params.skip-cert-verify": True},
        "P-HTTP-Plain": {"type": "http", "pos.0": "http-plain-user",
                         "pos.1": "http-plain-pass"},
        "P-WG": {"type": "WireGuard",
                 "wg.interface-ip": "172.16.0.2",
                 "wg.interface-ipv6": "fd01::2",
                 "wg.private-key":
                     "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
                 "wg.mtu": "1280", "wg.keepalive": "45",
                 "wg.udp": True,
                 "peer.0.public-key":
                     "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                 "peer.0.preshared-key":
                     "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",
                 "peer.0.allowed-ips": "0.0.0.0/0, ::/0",
                 "peer.0.endpoint": "wg.example.com:51820"},
        "P-WG-Alias": {"type": "WireGuard",
                       "wg.interface-ip": "172.16.0.3",
                       "wg.interface-ipv6": "fd01::3",
                       "wg.private-key": "cHJpdmF0ZS1rZXktYWxpYXM=",
                       "wg.mtu": "1420", "wg.keepalive": "30",
                       "peer.0.public-key": "cHVibGljLWtleS1hbGlhcw==",
                       "peer.0.preshared-key": "YWxpYXMtcHNr",
                       "peer.0.endpoint": "wg-alias.example.com:51821"},
        "P-AnyTLS": {"type": "AnyTLS", "pos.0": "anytls-pass",
                     "params.sni": "anytls-sni.example.com",
                     "params.skip-cert-verify": True,
                     "params.udp": True},
        "P-Mieru": {"type": "mieru", "server": "mieru.example.com",
                    "port": "8964", "pos.0": "mieru-user",
                    "pos.1": "mieru-pass", "params.udp": True},
    }
    for sample, fields in expected.items():
        actual = actuals.get(sample)
        if actual is None:
            check(False, "loon: sample %s missing" % sample,
                  _proto_of(sample), "loon")
            continue
        expect_fields(actual, fields, "loon", _proto_of(sample), sample)

    # Mieru port hopping and UDP transport have no Loon syntax, so the node
    # is skipped instead of being exported with a wrong endpoint.
    check(actuals.get("P-Mieru-PortRange") is None,
          "loon/Mieru P-Mieru-PortRange: port-hopping node skipped",
          "Mieru", "loon")

    # B1: ws Host under reality.
    actual = actuals.get("P-VLESS-RealityWS") or {}
    got = dget(actual, "params.host")
    check_bug(got == "vr-ws.example.com",
              "loon/VLESS P-VLESS-RealityWS: ws host preserved with "
              "reality-opts (got %r)" %
              (None if got is _MISSING else got), "VLESS", "loon", "B1")

    # B7 was withdrawn after re-checking the current Loon node manual
    # (https://nsloon.app/docs/Node/): the documented TLS SNI keyword is the
    # sni= parameter, which the expected dicts above already assert.
    # Legacy GitHub examples used tls-name=, but renaming would break the
    # current documented syntax, so no implementation change is made.


def check_loon_source(text):
    print("\n[loon-src] Loon profile as source (round trip)")
    expected = {
        "Mieru-Plain": ("Mieru", {
            "type": "mieru", "server": "mieru.example.com", "port": "8443",
            "pos.0": "alice", "pos.1": "your-password"}),
        "Mieru-Options": ("Mieru", {
            "type": "mieru", "server": "mieru-options.example.com",
            "port": "8444", "pos.0": "alice,with,comma",
            "pos.1": "pass word", "params.udp": False,
            "params.block-quic": False, "params.ip-mode": "prefer-v4",
            "params.server-dns":
                "223.5.5.5,https://dns.example.com/dns-query"}),
        "Mieru-Pattern": ("Mieru", {
            "type": "mieru", "server": "mieru-pattern.example.com",
            "port": "8445", "params.udp": True,
            "params.traffic-pattern":
                "CCoQARoECAEQAyIKCAMqBjBjYjFmZioECAwQGDIECAEQcA=="}),
    }
    for name, (proto, fields) in expected.items():
        actual = loon_proxy_actual(text, name)
        if actual is None:
            check(False, "loon-src: sample %s missing" % name, proto, "loon")
            continue
        expect_fields(actual, fields, "loon-src", proto, name)


# ---------------------------------------------------------------------------
# Quantumult X checks
# ---------------------------------------------------------------------------

def check_quanx(text):
    print("\n[quanx] Quantumult X field export")
    containers = parse_quanx(text)
    expected = {
        "P-SS": {"type": "shadowsocks", "server": "ss.example.com",
                 "port": "8388", "params.method": "aes-256-gcm",
                 "params.password": "ss-pass-123", "params.obfs": "http",
                 "params.obfs-host": "obfs.example.com",
                 "params.udp-relay": True},
        "P-SS-Basic": {"type": "shadowsocks",
                       "params.method": "chacha20-ietf-poly1305",
                       "params.password": "ss-basic-pass",
                       "params.udp-relay": True},
        "P-SSR": {"type": "shadowsocks", "params.method": "aes-256-cfb",
                  "params.password": "ssr-pass-456",
                  "params.ssr-protocol": "auth_chain_a",
                  "params.ssr-protocol-param": "9555:user",
                  "params.obfs": "tls1.2_ticket_auth",
                  "params.obfs-host": "download.example.com",
                  "params.udp-relay": True},
        "P-SSR-Plain": {"params.ssr-protocol": "origin",
                        "params.obfs": "plain",
                        "params.method": "aes-128-cfb",
                        "params.password": "ssr-plain-pass"},
        "P-VMess": {"type": "vmess",
                    "params.method": "chacha20-ietf-poly1305",
                    "params.password":
                        "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                    "params.obfs": "wss",
                    "params.obfs-host": "vm-ws.example.com",
                    "params.obfs-uri": "/vm-ws",
                    "params.tls-alpn": "02683208687474702f312e31",
                    "params.udp-relay": True,
                    "params.tls-verification": False},
        "P-VLESS": {"type": "vless", "params.method": "none",
                    "params.password":
                        "52396e06-041a-4cc2-be5c-8525eb457809",
                    "params.obfs": "over-tls",
                    "params.obfs-host": "vless-sni.example.com",
                    "params.reality-base64-pubkey":
                        "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                    "params.reality-hex-shortid": "0123456789abcdef",
                    "params.vless-flow": "xtls-rprx-vision",
                    "params.udp-relay": True,
                    "params.tls-verification": False},
        "P-VLESS-WS": {"type": "vless", "params.method": "none",
                       "params.password":
                           "6b1f3c2a-9d4e-4f7b-8a2c-3e5d7f9b1a2c",
                       "params.obfs": "wss",
                       "params.obfs-host": "vl-ws.example.com",
                       "params.obfs-uri": "/vl-ws",
                       "params.tls-alpn": "02683208687474702f312e31",
                       "params.udp-relay": True,
                       "params.tls-verification": False},
        "P-VLESS-RealityWS": {
            "type": "vless", "params.obfs": "wss",
            "params.obfs-uri": "/vr-ws",
            "params.reality-base64-pubkey":
                "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
            "params.reality-hex-shortid": "0123456789abcdef",
            "params.udp-relay": True},
        "P-Trojan": {"type": "trojan", "params.password":
                         "trojan-pass-789",
                     "params.obfs": "wss",
                     "params.obfs-host": "tr-ws.example.com",
                     "params.obfs-uri": "/tr-ws",
                     "params.tls-alpn": "08687474702f312e31",
                     "params.udp-relay": True,
                     "params.tls-verification": False},
        "P-Hysteria2": {"type": "hysteria2",
                        "params.password": "hy2-pass",
                        "params.tls-host": "hy2-sni.example.com",
                        "params.download-bandwidth": "150",
                        "params.salamander-password": "hy2-obfs",
                        "params.tls-verification": False},
        "P-Hysteria2-Gecko": {"type": "hysteria2",
                              "params.password": "hy2-gecko-pass",
                              "params.tls-host": "hy2-gecko-sni.example.com",
                              "params.download-bandwidth": "100",
                              "params.gecko-password": "hy2-gecko-obfs",
                              "params.salamander-password": None,
                              "params.tls-verification": False},
        "P-SOCKS": {"type": "socks5", "params.username": "socks-user",
                    "params.password": "socks-pass",
                    "params.over-tls": False,
                    "params.udp-relay": True},
        "P-HTTP": {"type": "http", "params.username": "http-user",
                   "params.password": "http-pass",
                   "params.over-tls": True,
                   "params.tls-verification": False},
        "P-HTTP-Plain": {"type": "http",
                         "params.username": "http-plain-user",
                         "params.password": "http-plain-pass",
                         "params.over-tls": False},
        "P-AnyTLS": {"type": "anytls", "params.password": "anytls-pass",
                     "params.over-tls": True,
                     "params.tls-host": "anytls-sni.example.com",
                     "params.udp-relay": True},
        "P-Mieru": {"type": "mieru", "server": "mieru.example.com",
                    "port": "8964", "params.username": "mieru-user",
                    "params.password": "mieru-pass",
                    "params.over-tls": None,
                    "params.udp-relay": True,
                    "params.udp-over-tcp": True},
    }
    for sample, fields in expected.items():
        actual = containers.get(sample)
        if actual is None:
            check(False, "quanx: sample %s missing" % sample,
                  _proto_of(sample), "quanx")
            continue
        expect_fields(actual, fields, "quanx", _proto_of(sample), sample)

    # B9: http over TLS keeps tls-host.
    actual = containers.get("P-HTTP") or {}
    got = dget(actual, "params.tls-host")
    check_bug(got == "http-sni.example.com",
              "quanx/HTTP P-HTTP: tls-host exported (got %r)" %
              (None if got is _MISSING else got), "HTTP", "quanx", "B9")

    # B1 on Quantumult X: wss has a single obfs-host slot that is used both
    # for the TLS handshake (REALITY server name) and for the HTTP Host
    # header (see Quantumult X sample.conf).  A REALITY node therefore must
    # put the SNI there; the parser-side B1 fix is verified via the other
    # targets which can carry Host and SNI separately.
    actual = containers.get("P-VLESS-RealityWS") or {}
    got = dget(actual, "params.obfs-host")
    check(got == "vlessrws-sni.example.com",
          "quanx/VLESS P-VLESS-RealityWS: obfs-host carries REALITY SNI "
          "(got %r)" % (None if got is _MISSING else got),
          "VLESS", "quanx")

    # Mieru port hopping has no Quantumult X syntax, so the node is skipped.
    check("P-Mieru-PortRange" not in containers,
          "quanx/Mieru P-Mieru-PortRange: port-hopping node skipped",
          "Mieru", "quanx")


def check_quanx_source(text):
    print("\n[quanx-src] Quantumult X profile as source (round trip)")
    containers = parse_quanx(text)

    expected = {
        "Q-Mieru": ("Mieru", {
            "type": "mieru", "server": "qx-mieru.example.com",
            "port": "443", "params.username": "qx-user",
            "params.password": "qx-pass",
            "params.over-tls": None,
            "params.fast-open": False,
            "params.udp-relay": True,
            "params.udp-over-tcp": True}),
        "Q-Mieru-TLS": ("Mieru", {
            "type": "mieru", "server": "qx-mieru-tls.example.com",
            "params.username": "qx-tls-user",
            "params.password": "qx-tls-pass",
            "params.over-tls": True,
            "params.tls-host": "qx-mieru-sni.example.com",
            "params.tls-verification": True,
            "params.udp-relay": False,
            "params.udp-over-tcp": None}),
        "Q-Mieru-Reality": ("Mieru", {
            "type": "mieru", "server": "qx-mieru-reality.example.com",
            "params.over-tls": True,
            "params.tls-host": "apple.com",
            "params.reality-base64-pubkey":
                "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
            "params.reality-hex-shortid": "0123456789abcdef",
            "params.udp-relay": True,
            "params.udp-over-tcp": True}),
        "Q-SS-SpV1": ("SS", {
            "type": "shadowsocks", "server": "qx-ss.example.com",
            "params.method": "aes-256-gcm",
            "params.password": "qx-ss-pass",
            "params.udp-relay": True,
            "params.udp-over-tcp": "sp.v1"}),
        "Q-SS-SpV2": ("SS", {
            "type": "shadowsocks", "server": "qx-ss2.example.com",
            "params.method": "chacha20-ietf-poly1305",
            "params.password": "qx-ss2-pass",
            "params.udp-relay": True,
            "params.udp-over-tcp": "sp.v2"}),
        "Q-SS-Bool": ("SS", {
            "type": "shadowsocks", "server": "qx-ss3.example.com",
            "params.method": "aes-128-gcm",
            "params.password": "qx-ss3-pass",
            "params.udp-relay": True,
            "params.udp-over-tcp": True}),
        "Q-Hy2-Gecko": ("Hysteria2", {
            "type": "hysteria2", "server": "qx-hy2.example.com",
            "params.password": "qx-hy2-pass",
            "params.gecko-password": "qx-gecko-key",
            "params.salamander-password": None,
            "params.tls-host": "qx-hy2-sni.example.com",
            "params.tls-verification": True,
            "params.udp-relay": True,
            "params.download-bandwidth": "100"}),
    }
    for tag, (proto, fields) in expected.items():
        actual = containers.get(tag)
        if actual is None:
            check(False, "quanx-src: sample %s missing" % tag, proto, "quanx")
            continue
        expect_fields(actual, fields, "quanx-src", proto, tag)

    # ';' comment lines inside [server_local] must not create nodes.
    check("Q-Mieru-Commented" not in containers,
          "quanx-src: ';' comment line ignored", "Mieru", "quanx")


# ---------------------------------------------------------------------------
# sing-box checks
# ---------------------------------------------------------------------------

def check_singbox(text):
    print("\n[singbox] sing-box outbound field export")
    data = json.loads(text)
    outbounds = {entry.get("tag"): entry for entry in data.get("outbounds", [])}
    endpoints = {entry.get("tag"): entry for entry in data.get("endpoints", [])}

    expected = {
        "P-SS": {"type": "shadowsocks", "server": "ss.example.com",
                 "server_port": 8388, "method": "aes-256-gcm",
                 "password": "ss-pass-123", "plugin": "obfs-local",
                 "plugin_opts":
                     "obfs=http;obfs-host=obfs.example.com"},
        "P-SS-Basic": {"type": "shadowsocks",
                       "method": "chacha20-ietf-poly1305",
                       "password": "ss-basic-pass"},
        "P-VMess": {"type": "vmess",
                    "uuid": "0233d11c-15a4-47d3-ade3-48ffca0ce119",
                    "alter_id": 0, "security": "auto",
                    "transport.type": "ws", "transport.path": "/vm-ws",
                    "transport.headers.Host": "vm-ws.example.com",
                    "tls.enabled": True,
                    "tls.server_name": "vm-sni.example.com",
                    "tls.insecure": True,
                    "tls.alpn": ["h2", "http/1.1"]},
        "P-VLESS": {"type": "vless",
                    "uuid": "52396e06-041a-4cc2-be5c-8525eb457809",
                    "flow": "xtls-rprx-vision",
                    "tls.enabled": True,
                    "tls.server_name": "vless-sni.example.com",
                    "tls.reality.public_key":
                        "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
                    "tls.reality.short_id": "0123456789abcdef",
                    "tls.utls.enabled": True,
                    "tls.utls.fingerprint": "chrome"},
        "P-VLESS-WS": {"type": "vless",
                       "uuid": "6b1f3c2a-9d4e-4f7b-8a2c-3e5d7f9b1a2c",
                       "transport.type": "ws",
                       "transport.path": "/vl-ws",
                       "transport.headers.Host": "vl-ws.example.com",
                       "tls.enabled": True, "tls.insecure": True},
        "P-VLESS-RealityWS": {
            "type": "vless",
            "uuid": "9c8b7a65-4321-4def-80ab-cd12ef345678",
            "transport.type": "ws", "transport.path": "/vr-ws",
            "tls.enabled": True,
            "tls.reality.public_key":
                "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk",
            "tls.reality.short_id": "0123456789abcdef",
            "tls.utls.fingerprint": "chrome"},
        "P-Trojan": {"type": "trojan", "password": "trojan-pass-789",
                     "transport.type": "ws", "transport.path": "/tr-ws",
                     "transport.headers.Host": "tr-ws.example.com",
                     "tls.enabled": True,
                     "tls.server_name": "trojan-sni.example.com",
                     "tls.insecure": True,
                     "tls.alpn": ["http/1.1"]},
        "P-VMess-Smux": {"type": "vmess",
                         "multiplex.enabled": True,
                         "multiplex.protocol": "smux",
                         "multiplex.max_connections": 4,
                         "multiplex.padding": True},
        "P-Trojan-Smux": {"type": "trojan",
                          "multiplex.enabled": True,
                          "multiplex.protocol": "yamux",
                          "multiplex.max_connections": 2},
        "P-VLESS-Smux": {"type": "vless",
                         "multiplex.enabled": True,
                         "multiplex.protocol": "h2mux",
                         "multiplex.max_connections": None,
                         "multiplex.max_streams": 8,
                         "multiplex.padding": True},
        "P-Hysteria": {"type": "hysteria", "obfs": "xplus",
                       "auth_str": "hy-auth"},
        "P-Hysteria2": {"type": "hysteria2", "password": "hy2-pass",
                        "up_mbps": 30, "down_mbps": 150,
                        "obfs.type": "salamander",
                        "obfs.password": "hy2-obfs"},
        "P-TUIC": {"type": "tuic",
                   "uuid": "7d3a5c2e-1b4f-4a6d-9c8e-2f5b7a9d1c3e",
                   "password": "tuic-pass"},
        "P-SOCKS": {"type": "socks", "server": "socks.example.com",
                    "server_port": 1080, "version": "5",
                    "username": "socks-user", "password": "socks-pass"},
        "P-HTTP": {"type": "http", "username": "http-user",
                   "password": "http-pass", "tls.enabled": True,
                   "tls.server_name": "http-sni.example.com",
                   "tls.insecure": True},
        "P-HTTP-Plain": {"type": "http", "username": "http-plain-user",
                         "password": "http-plain-pass", "tls.enabled": None},
        "P-WG": {"type": "wireguard",
                 "address": ["172.16.0.2/32", "fd01::2/128"],
                 "private_key":
                     "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
                 "peers.0.address": "wg.example.com",
                 "peers.0.port": 51820,
                 "peers.0.public_key":
                     "JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",
                 "peers.0.pre_shared_key":
                     "yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",
                 "peers.0.allowed_ips": ["0.0.0.0/0", "::/0"],
                 "peers.0.persistent_keepalive_interval": 45,
                 "mtu": 1280},
        "P-WG-Alias": {"type": "wireguard",
                       "address": ["172.16.0.3/32", "fd01::3/128"],
                       "private_key": "cHJpdmF0ZS1rZXktYWxpYXM=",
                       "peers.0.address": "wg-alias.example.com",
                       "peers.0.port": 51821,
                       "peers.0.public_key": "cHVibGljLWtleS1hbGlhcw==",
                       "peers.0.pre_shared_key": "YWxpYXMtcHNr",
                       "peers.0.allowed_ips": ["0.0.0.0/0", "::/0"],
                       "peers.0.persistent_keepalive_interval": 30,
                       "mtu": 1420},
        "P-AnyTLS": {"type": "anytls", "server": "anytls.example.com",
                     "server_port": 443},
    }
    for sample, fields in expected.items():
        actual = endpoints.get(sample) if sample.startswith("P-WG") else outbounds.get(sample)
        if actual is None:
            check(False, "singbox: sample %s missing" % sample,
                  _proto_of(sample), "singbox")
            continue
        expect_fields(actual, fields, "singbox", _proto_of(sample), sample)

    check("P-WG" not in outbounds and "P-WG-Alias" not in outbounds,
          "singbox: WireGuard nodes are not exported as deprecated outbounds",
          "WireGuard", "singbox")
    check_absent(["P-SSR", "P-SSR-Plain"], text, "SSR", "singbox")
    for sample in ("P-VMess", "P-VLESS", "P-Trojan"):
        check("multiplex" not in (outbounds.get(sample) or {}),
              "singbox: %s without smux keeps no multiplex field" % sample,
              _proto_of(sample), "singbox")

    # B3: bandwidth fields and TLS for Hysteria/Hysteria2.
    actual = outbounds.get("P-Hysteria") or {}
    for field, want in (("up_mbps", 20), ("down_mbps", 100)):
        got = dget(actual, field)
        check_bug(got == want,
                  "singbox/Hysteria P-Hysteria: %s == %s (got %r)" %
                  (field, want, None if got is _MISSING else got),
                  "Hysteria", "singbox", "B3")
    check_bug(dget(actual, "tls.enabled") is True,
              "singbox/Hysteria P-Hysteria: tls block exported",
              "Hysteria", "singbox", "B3")

    actual = outbounds.get("P-Hysteria2") or {}
    check_bug(dget(actual, "tls.enabled") is True,
              "singbox/Hysteria2 P-Hysteria2: tls block exported",
              "Hysteria2", "singbox", "B3")

    # B4: TUIC extra fields.
    actual = outbounds.get("P-TUIC") or {}
    for field, want in (("congestion_control", "bbr"),
                        ("udp_relay_mode", "native"),
                        ("zero_rtt_handshake", True),
                        ("tls.enabled", True)):
        got = dget(actual, field)
        check_bug(values_equal(got, want),
                  "singbox/TUIC P-TUIC: %s == %r (got %r)" %
                  (field, want, None if got is _MISSING else got),
                  "TUIC", "singbox", "B4")

    # B5: AnyTLS password + tls, not users[].
    actual = outbounds.get("P-AnyTLS") or {}
    check_bug(dget(actual, "password") == "anytls-pass",
              "singbox/AnyTLS P-AnyTLS: password field exported",
              "AnyTLS", "singbox", "B5")
    check_bug(dget(actual, "tls.enabled") is True,
              "singbox/AnyTLS P-AnyTLS: tls block exported",
              "AnyTLS", "singbox", "B5")

    # B6: VLESS ws TLS server_name must come from SNI, keep alpn and utls.
    actual = outbounds.get("P-VLESS-WS") or {}
    got = dget(actual, "tls.server_name")
    check_bug(got == "vlessws-sni.example.com",
              "singbox/VLESS P-VLESS-WS: tls.server_name from SNI (got %r)" %
              (None if got is _MISSING else got), "VLESS", "singbox", "B6")
    got = dget(actual, "tls.alpn")
    check_bug(values_equal(got, ["h2", "http/1.1"]),
              "singbox/VLESS P-VLESS-WS: tls.alpn exported (got %r)" %
              (None if got is _MISSING else got), "VLESS", "singbox", "B6")
    got = dget(actual, "tls.utls.fingerprint")
    check_bug(got == "chrome",
              "singbox/VLESS P-VLESS-WS: utls fingerprint exported (got %r)" %
              (None if got is _MISSING else got), "VLESS", "singbox", "B6")

    actual = outbounds.get("P-VMess") or {}
    got = dget(actual, "tls.utls.fingerprint")
    check_bug(got == "chrome",
              "singbox/VMess P-VMess: utls fingerprint exported (got %r)" %
              (None if got is _MISSING else got), "VMess", "singbox", "B6")


def check_singbox_naive(text, prefix="singbox", expect_http=True):
    print("\n[%s] naive outbound field export" % prefix)
    data = json.loads(text)
    outbounds = {entry.get("tag"): entry for entry in data.get("outbounds", [])}

    expected = {
        "N-Naive": {"type": "naive", "server": "naive.example.com",
                    "server_port": 8443, "username": "naive-user",
                    "password": "naive-pass",
                    "insecure_concurrency": 4,
                    "tls.enabled": True,
                    "tls.server_name": "naive-sni.example.com"},
        "N-Naive-QUIC": {"type": "naive", "server": "naive-quic.example.com",
                         "server_port": 443, "quic": True,
                         "username": "naive-quic-user",
                         "password": "naive-quic-pass",
                         "tls.enabled": True},
        "N-Naive-PassOnly": {"type": "naive",
                             "server": "naive-bare.example.com",
                             "server_port": 443, "username": None,
                             "password": "naive-only-pass",
                             "tls.enabled": True},
        "N-Naive-IPv6": {"type": "naive", "server": "2001:db8::1",
                         "server_port": 8443,
                         "username": "naive-v6-user",
                         "password": "naive-v6-pass",
                         "tls.enabled": True},
        # sing-box has no plaintext HTTP mode; the node keeps TLS enabled.
        "N-Naive-HTTP": {"type": "naive",
                         "server": "naive-http.example.com",
                         "server_port": 8080,
                         "username": "naive-http-user",
                         "password": "naive-http-pass",
                         "tls.enabled": True},
    }
    if not expect_http:
        expected.pop("N-Naive-HTTP")
    for sample, fields in expected.items():
        actual = outbounds.get(sample)
        if actual is None:
            check(False, "%s: naive sample %s missing" % (prefix, sample),
                  "Naive", "singbox")
            continue
        expect_fields(actual, fields, "singbox", "Naive", sample)

    # naive only accepts server_name/certificate/certificate_path/ech in its
    # TLS block, so insecure/alpn/utls must never be emitted for it.
    for sample in NAIVE_SAMPLE_NAMES:
        tls = (outbounds.get(sample) or {}).get("tls") or {}
        check(not any(key in tls for key in ("insecure", "alpn", "utls")),
              "%s/Naive %s: tls keeps no insecure/alpn/utls" % (prefix, sample),
              "Naive", "singbox")


# ---------------------------------------------------------------------------
# Mellow, SSSub, mixed checks
# ---------------------------------------------------------------------------

def check_mellow(text):
    print("\n[mellow] Mellow field export")
    entries = parse_mellow(text)

    # SS with plugin is intentionally skipped by proxyToMellow.
    check(not name_present(text, "P-SS"),
          "mellow/SS: SS with plugin skipped (expected)", "SS", "mellow")

    entry = entries.get("P-SS-Basic")
    check(entry is not None, "mellow/SS: P-SS-Basic exported", "SS", "mellow")
    if entry is not None:
        check(entry["kind"] == "ss" and entry["uri"].startswith("ss://"),
              "mellow/SS: ss:// endpoint", "SS", "mellow")
        parsed = parse_ss_uri(entry["uri"])
        check(parsed["host"] == "ss-basic.example.com" and
              parsed["port"] == "8389",
              "mellow/SS: host/port preserved", "SS", "mellow")
        # Never echo the password value itself into stdout.
        check_bug(parsed["method"] == "chacha20-ietf-poly1305" and
                  parsed["password"] == "ss-basic-pass",
                  "mellow/SS: cipher/password preserved (got %r)" %
                  parsed["method"],
                  "SS", "mellow", "B2")

    entry = entries.get("P-VMess")
    check(entry is not None, "mellow/VMess: P-VMess exported",
          "VMess", "mellow")
    if entry is not None:
        endpoint = urllib.parse.urlsplit(entry["uri"])
        check(entry["kind"] == "vmess1" and
              endpoint.hostname == "vm.example.com" and
              endpoint.port == 443,
              "mellow/VMess: vmess1 endpoint", "VMess", "mellow")
        check_bug("0233d11c-15a4-47d3-ade3-48ffca0ce119" in entry["uri"],
                  "mellow/VMess: uuid preserved", "VMess", "mellow", "B2")
        check_bug("network=ws" in entry["uri"],
                  "mellow/VMess: network=ws preserved", "VMess", "mellow",
                  "B2")
        check_bug("tls=true" in entry["uri"],
                  "mellow/VMess: tls=true preserved", "VMess", "mellow", "B2")

    for sample, proto in (("P-SOCKS", "SOCKS5"), ("P-HTTP-Plain", "HTTP")):
        entry = entries.get(sample)
        check(entry is not None, "mellow/%s: %s exported" % (proto, sample),
              proto, "mellow")
        if entry is None:
            continue
        check(entry["kind"] == "builtin" and entry["sub"] == "socks"
              if proto == "SOCKS5" else
              entry["kind"] == "builtin" and entry["sub"] == "http",
              "mellow/%s: builtin type" % proto, proto, "mellow")
        check(bool(entry["params"].get("address")),
              "mellow/%s: address exported" % proto, proto, "mellow")
        check_bug(bool(entry["params"].get("user")),
                  "mellow/%s: username preserved" % proto, proto, "mellow",
                  "B2")
        check_bug(bool(entry["params"].get("pass")),
                  "mellow/%s: password preserved" % proto, proto, "mellow",
                  "B2")

    # HTTPS proxies have no mellow representation.
    check(not name_present(text, "P-HTTP"),
          "mellow/HTTP: TLS proxy skipped (expected)", "HTTP", "mellow")


def check_sssub(text):
    print("\n[sssub] SIP008 field export")
    items = json.loads(text)
    by_remarks = {item.get("remarks"): item for item in items}

    expected = {
        "P-SS": {"server": "ss.example.com", "server_port": 8388,
                 "method": "aes-256-gcm", "password": "ss-pass-123",
                 "plugin": "obfs-local",
                 "plugin_opts": "obfs=http;obfs-host=obfs.example.com"},
        "P-SS-Basic": {"server": "ss-basic.example.com",
                       "server_port": 8389,
                       "method": "chacha20-ietf-poly1305",
                       "password": "ss-basic-pass"},
        "P-SSR-Plain": {"server": "ssr-plain.example.com",
                        "server_port": 8400, "method": "aes-128-cfb",
                        "password": "ssr-plain-pass"},
    }
    for sample, fields in expected.items():
        actual = by_remarks.get(sample)
        if actual is None:
            check(False, "sssub: sample %s missing" % sample,
                  _proto_of(sample), "sssub")
            continue
        expect_fields(actual, fields, "sssub", _proto_of(sample), sample)

    # SSR with a real protocol/obfs cannot be represented in SIP008.
    check(not name_present(text, "P-SSR"),
          "sssub/SSR: non origin/plain SSR skipped (expected)",
          "SSR", "sssub")


def check_mixed(text):
    print("\n[mixed] Share-link subscription field export")
    entries = parse_mixed(text)

    expected_schemes = {
        "P-SS": "ss", "P-SS-Basic": "ss", "P-SSR": "ssr",
        "P-SSR-Plain": "ssr", "P-VMess": "vmess", "P-Trojan": "trojan",
        "P-WG": "wireguard", "P-WG-Alias": "wireguard",
    }
    for sample, scheme in expected_schemes.items():
        entry = entries.get(sample)
        if entry is None:
            check(False, "mixed: sample %s missing" % sample,
                  _proto_of(sample), "mixed")
            continue
        check(entry["scheme"] == scheme,
              "mixed/%s %s: scheme %s" % (_proto_of(sample), sample, scheme),
              _proto_of(sample), "mixed")

    entry = entries.get("P-SS")
    if entry:
        parsed = parse_ss_uri(entry["uri"])
        check(parsed["method"] == "aes-256-gcm" and
              parsed["password"] == "ss-pass-123",
              "mixed/SS P-SS: cipher/password in userinfo", "SS", "mixed")
        plugin = parsed["query"].get("plugin", [""])[0]
        check(plugin.startswith("obfs-local;obfs=http") and
              "obfs-host=obfs.example.com" in plugin,
              "mixed/SS P-SS: plugin/plugin opts", "SS", "mixed")
        check(parsed["query"].get("udp", [""])[0] == "1",
              "mixed/SS P-SS: udp flag", "SS", "mixed")

    entry = entries.get("P-SSR")
    if entry:
        parsed = decode_ssr_uri(entry["uri"])
        check(parsed.get("protocol") == "auth_chain_a" and
              parsed.get("method") == "aes-256-cfb" and
              parsed.get("obfs") == "tls1.2_ticket_auth" and
              parsed.get("password") == "ssr-pass-456",
              "mixed/SSR P-SSR: protocol/method/obfs/password", "SSR",
              "mixed")
        check(parsed.get("query", {}).get("protoparam", [""])[0] == "9555:user",
              "mixed/SSR P-SSR: protocol param", "SSR", "mixed")

    entry = entries.get("P-VMess")
    if entry:
        body = entry["uri"].split("://", 1)[1]
        body += "=" * (-len(body) % 4)
        vmess = json.loads(base64.b64decode(body).decode())
        check(vmess.get("id") == "0233d11c-15a4-47d3-ade3-48ffca0ce119"
              and vmess.get("add") == "vm.example.com" and
              vmess.get("port") == "443",
              "mixed/VMess P-VMess: uuid/server/port", "VMess", "mixed")
        check(vmess.get("net") == "ws" and
              vmess.get("path") == "/vm-ws" and
              vmess.get("host") == "vm-ws.example.com",
              "mixed/VMess P-VMess: ws transport fields", "VMess", "mixed")
        check(vmess.get("tls") == "tls" and
              vmess.get("sni") == "vm-sni.example.com",
              "mixed/VMess P-VMess: tls/sni", "VMess", "mixed")

    entry = entries.get("P-Trojan")
    if entry:
        query = urllib.parse.parse_qs(
            entry["uri"].split("?", 1)[1], keep_blank_values=True)
        check(query.get("sni", [""])[0] == "trojan-sni.example.com" and
              query.get("ws", [""])[0] == "1" and
              query.get("wspath", [""])[0] == "/tr-ws",
              "mixed/Trojan P-Trojan: sni/ws/path", "Trojan", "mixed")
        check("trojan-pass-789@trojan.example.com:9443" in entry["uri"],
              "mixed/Trojan P-Trojan: password/server/port", "Trojan",
              "mixed")

    entry = entries.get("P-WG")
    if entry:
        query = urllib.parse.parse_qs(
            entry["uri"].split("?", 1)[1], keep_blank_values=True)
        check(query.get("private-key", [""])[0] ==
              "qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",
              "mixed/WireGuard P-WG: private-key", "WireGuard", "mixed")
        check(query.get("allowed-ips", [""])[0] == "0.0.0.0/0, ::/0",
              "mixed/WireGuard P-WG: allowed-ips", "WireGuard", "mixed")
        check("JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=@wg.example.com"
              ":51820" in entry["uri"],
              "mixed/WireGuard P-WG: public-key/endpoint", "WireGuard",
              "mixed")


def check_mixed_naive(text, prefix="mixed", expect_http=True):
    print("\n[%s] naive share-link field export" % prefix)
    entries = parse_mixed(text)

    expected = {
        "N-Naive": "naive+https://naive-user:naive-pass@naive.example.com:8443"
                   "?sni=naive-sni.example.com&insecure-concurrency=4",
        "N-Naive-QUIC": "naive+quic://naive-quic-user:naive-quic-pass"
                        "@naive-quic.example.com:443",
        "N-Naive-PassOnly": "naive+https://naive-only-pass"
                            "@naive-bare.example.com:443",
        "N-Naive-IPv6": "naive+https://naive-v6-user:naive-v6-pass"
                        "@[2001:db8::1]:8443",
        "N-Naive-HTTP": "naive+http://naive-http-user:naive-http-pass"
                        "@naive-http.example.com:8080",
    }
    if not expect_http:
        expected.pop("N-Naive-HTTP")
    for sample, uri in expected.items():
        entry = entries.get(sample)
        if entry is None:
            check(False, "%s: naive sample %s missing" % (prefix, sample),
                  "Naive", "mixed")
            continue
        check(entry["uri"] == uri,
              "%s/Naive %s: uri == %r (got %r)" % (prefix, sample, uri,
                                                   entry["uri"]),
              "Naive", "mixed")


def check_naive_clash_fields(text, expected, prefix):
    print("\n[%s] naive Clash/mihomo field export" % prefix)
    proxies = clash_proxies(text)
    for sample, fields in expected.items():
        actual = proxies.get(sample)
        if actual is None:
            check(False, "%s: naive sample %s missing" % (prefix, sample),
                  "Naive", "clash")
            continue
        expect_fields(actual, fields, "clash", "Naive", sample)


def check_naive_clash_uri(text):
    check_naive_clash_fields(text, {
        "N-Naive": {"type": "naive", "server": "naive.example.com",
                    "port": 8443, "username": "naive-user",
                    "password": "naive-pass",
                    "sni": "naive-sni.example.com",
                    "insecure-concurrency": 4, "protocol": None},
        "N-Naive-QUIC": {"type": "naive", "server": "naive-quic.example.com",
                         "port": 443, "username": "naive-quic-user",
                         "password": "naive-quic-pass", "protocol": "quic",
                         "sni": None},
        "N-Naive-PassOnly": {"type": "naive",
                             "server": "naive-bare.example.com",
                             "port": 443, "username": None,
                             "password": "naive-only-pass"},
        "N-Naive-IPv6": {"type": "naive", "server": "2001:db8::1",
                         "port": 8443, "username": "naive-v6-user",
                         "password": "naive-v6-pass"},
        "N-Naive-HTTP": {"type": "naive",
                         "server": "naive-http.example.com",
                         "port": 8080, "protocol": "http",
                         "sni": None},
    }, "naive-uri")


def check_naive_clash_source(text):
    check_naive_clash_fields(text, {
        "N-Clash-Https": {
            "type": "naive",
            "server": "naive-clash.example.com",
            "port": 8443,
            "username": "clash-user",
            "password": "clash-pass",
            "protocol": None,  # https is mihomo's default
            "sni": "clash-sni.example.com",
            # mihomo's naive outbound has no skip-cert-verify option.
            "skip-cert-verify": None,
            "udp": True,
            "udp-over-tcp": True,
            "udp-over-tcp-version": 2,
            "insecure-concurrency": 3,
            "idle-timeout": 600,
            "tunnel-timeout": 1800,
            "extra-headers": "X-Example: value",
            "ca": "TEST-CA-PEM",
            "ech-opts.enable": True,
            "ech-opts.config": "RUNIQ09ORklH",
            "ech-opts.query-server-name": "ech.example.com",
            "ip-version": "dual",
            "dialer-proxy": "DIRECT",
        },
        "N-Clash-Http": {
            "type": "naive",
            "server": "naive-http.example.com",
            "port": 8080,
            "username": "http-user",
            "password": "http-pass",
            "protocol": "http",
            "sni": None,
            "skip-cert-verify": None,
            "udp": None,
        },
        "N-Clash-Quic": {
            "type": "naive",
            "server": "naive-quic2.example.com",
            "port": 443,
            "username": None,
            "password": "quic-pass",
            "protocol": "quic",
        },
    }, "naive-clash-src")


def check_naive_clash_singbox(text):
    print("\n[naive-clash-src] naive sing-box field export")
    data = json.loads(text)
    outbounds = {entry.get("tag"): entry for entry in data.get("outbounds", [])}
    expected = {
        "N-Clash-Https": {
            "type": "naive",
            "server": "naive-clash.example.com",
            "server_port": 8443,
            "username": "clash-user",
            "password": "clash-pass",
            "insecure_concurrency": 3,
            "udp_over_tcp.enabled": True,
            "udp_over_tcp.version": 2,
            "extra_headers.X-Example": "value",
            "tls.enabled": True,
            "tls.server_name": "clash-sni.example.com",
            "tls.certificate": "TEST-CA-PEM",
            "tls.ech.enabled": True,
            "tls.ech.config": "-----BEGIN ECH CONFIGS-----\n"
                              "RUNIQ09ORklH\n"
                              "-----END ECH CONFIGS-----",
            "tls.ech.query_server_name": "ech.example.com",
        },
        "N-Clash-Http": {
            "type": "naive",
            "server": "naive-http.example.com",
            "server_port": 8080,
            "username": "http-user",
            "password": "http-pass",
            # sing-box has no plaintext HTTP mode, so TLS stays enabled.
            "tls.enabled": True,
        },
        "N-Clash-Quic": {
            "type": "naive",
            "server": "naive-quic2.example.com",
            "server_port": 443,
            "username": None,
            "password": "quic-pass",
            "quic": True,
        },
    }
    for sample, fields in expected.items():
        actual = outbounds.get(sample)
        if actual is None:
            check(False, "naive-clash-src: naive sample %s missing" % sample,
                  "Naive", "singbox")
            continue
        expect_fields(actual, fields, "singbox", "Naive", sample)


def parse_tsubasa_uri(uri):
    if not uri.startswith("tsubasa://"):
        return None
    body = uri[len("tsubasa://"):]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    name = ""
    if "#" in body:
        body, name = body.rsplit("#", 1)
        name = urllib.parse.unquote(name)
    userinfo, sep, hostport = body.rpartition("@")
    if not sep:
        return None
    password = urllib.parse.unquote(userinfo)
    if hostport.startswith("["):
        host, sep2, port = hostport[1:].partition("]:")
        if not sep2:
            return None
    else:
        host, sep2, port = hostport.rpartition(":")
        if not sep2:
            return None
    params = {key: values[0] for key, values in
              urllib.parse.parse_qs(query, keep_blank_values=True).items()}
    return {"password": password, "host": host, "port": port,
            "name": name, "query": params}


def check_tsubasa_clash(text):
    print("\n[tsubasa-clash-src] Tsubasa Clash/mihomo field export")
    proxies = clash_proxies(text)
    expected = {
        "P-Tsubasa": {
            "type": "tsubasa", "server": "tsubasa.example.com",
            "port": "15300", "password": "ts-pass-123", "udp": True,
            "tfo": True,
            "fast-open": None,
            "paths": "2", "also": ["192.0.2.10", "192.0.2.11:15301"],
            "servers": ["backup.example.com:15300"],
            "keepalive": "15s", "hop": "15m", "mtu": "1452",
            "window": "340-560", "policy": "padup",
            "conn-window": "32M", "stream-window": "8M",
            "stream-send-buffer": "8M", "max-rate": "100M",
            "tail-repair": False, "reorder": True,
            "reorder-hold": "40ms", "reorder-depth": "256",
            "fec": True, "fec-gen": "16", "fec-min": "2",
            "fec-max": "8", "fec-flush": "25ms", "fec-adapt": "2s",
            "fec-target": "0.001", "harq": True, "cc": True,
            "calibrate": False, "calibrate-sizes": [64, 128, 256],
            "calibrate-min": "48", "calibrate-max": "1400",
            "calibrate-repeat": "3", "calibrate-timeout": "600ms",
            "calibrate-interval": "5m", "pmtu": True, "obfs": True,
            "obfs-prefix": "tls", "autotune": "5m", "rests": False,
            "look": None, "look-name": None, "hello": None,
        },
        "P-Tsubasa-Min": {
            "type": "tsubasa", "server": "ts-min.example.com",
            "port": "15301", "password": "min-pass", "udp": True,
            "paths": None, "mtu": None, "fec": None, "obfs": None,
            "look": None, "conn-window": None, "servers": None,
        },
        "P-Tsubasa-QUIC": {
            "type": "tsubasa", "server": "ts-quic.example.com",
            "port": "15302", "password": "quic-pass", "udp": True,
            "look": "quic", "look-name": "www.example.com",
            "hello": "browser", "rests": True, "obfs": None,
            "obfs-prefix": None,
        },
        # cbfc624: no port key — the first ports entry becomes the port
        "P-Tsubasa-Ports": {
            "type": "tsubasa", "server": "ts-ports.example.com",
            "port": "443", "password": "ports-pass", "udp": True,
            "ports": "443,8443-8445", "renew-flows": True,
            "look": "quic",
            "look-name": "www.example.com,www.example.org",
        },
    }
    for sample, fields in expected.items():
        actual = proxies.get(sample)
        if actual is None:
            check(False, "tsubasa-clash-src: sample %s missing" % sample,
                  "Tsubasa", "clash")
            continue
        expect_fields(actual, fields, "clash", "Tsubasa", sample)


def check_tsubasa_clash_uri(text):
    print("\n[tsubasa-uri] Tsubasa share-link field import to Clash")
    proxies = clash_proxies(text)
    expected = {
        "U-Tsubasa": {
            "type": "tsubasa", "server": "tsubasa-uri.example.com",
            "port": "15300", "password": "ts:pass@word", "udp": True,
            "look": "quic", "look-name": "uri-sni.example.com",
            "hello": "browser",
            "also": ["192.0.2.1", "192.0.2.2:15301"],
            "obfs": None,
        },
        "U-Tsubasa-Obfs": {
            "type": "tsubasa", "server": "tsubasa-obfs.example.com",
            "port": "15301", "password": "ts-uri-pass", "udp": True,
            "obfs": True, "look": None, "obfs-prefix": None,
        },
        "U-Tsubasa-IPv6": {
            "type": "tsubasa", "server": "2001:db8::1",
            "port": "15302", "password": "ts-v6-pass", "udp": True,
            "look": None, "obfs": None,
        },
        "U-Tsubasa-Legacy": {
            "type": "tsubasa", "server": "legacy.example.com",
            "port": "15303", "password": "legacy-pass", "udp": True,
            # transport=tcp + look=tls remaps to look=quic (mihomo converter)
            "look": "quic", "look-name": "legacy-sni.example.com",
            "obfs": None,
        },
        "U-Tsubasa-Ports": {
            "type": "tsubasa", "server": "ts-ports-uri.example.com",
            "port": "443", "password": "ports-pass", "udp": True,
            "ports": "443,8443",
        },
    }
    for sample, fields in expected.items():
        actual = proxies.get(sample)
        if actual is None:
            check(False, "tsubasa-uri: sample %s missing" % sample,
                  "Tsubasa", "clash")
            continue
        expect_fields(actual, fields, "clash", "Tsubasa", sample)
    # links rejected by the parse rules must not survive the import
    for sample in TSUBASA_REJECTED:
        check(sample not in proxies,
              "tsubasa-uri: rejected link %s dropped" % sample,
              "Tsubasa", "clash")


def check_tsubasa_mixed(text, prefix):
    print("\n[%s] Tsubasa share-link export" % prefix)
    entries = parse_mixed(text)
    for name in ("P-Tsubasa", "P-Tsubasa-Min", "P-Tsubasa-QUIC",
                 "P-Tsubasa-Ports",
                 "U-Tsubasa", "U-Tsubasa-Obfs", "U-Tsubasa-IPv6",
                 "U-Tsubasa-Legacy", "U-Tsubasa-Ports"):
        if name not in entries:
            continue    # uri source carries only U-* names and vice versa
        entry = entries[name]
        check(entry["scheme"] == "tsubasa",
              "%s/Tsubasa %s: scheme tsubasa" % (prefix, name),
              "Tsubasa", "mixed")
        parsed = parse_tsubasa_uri(entry["uri"])
        if parsed is None:
            check(False, "%s/Tsubasa %s: link parses" % (prefix, name),
                  "Tsubasa", "mixed")
            continue
        # parse_mixed keys entries by the decoded fragment, so the node name
        # round-trip is already proven by the lookup above
        if name == "P-Tsubasa":
            check(parsed["password"] == "ts-pass-123" and
                  parsed["host"] == "tsubasa.example.com" and
                  parsed["port"] == "15300" and
                  parsed["query"].get("obfs") == "tls" and
                  parsed["query"].get("also") ==
                  "192.0.2.10,192.0.2.11:15301" and
                  "look" not in parsed["query"],
                  "%s/Tsubasa P-Tsubasa: password/host/obfs/also" % prefix,
                  "Tsubasa", "mixed")
        elif name == "P-Tsubasa-Min":
            check(parsed["password"] == "min-pass" and
                  parsed["host"] == "ts-min.example.com" and
                  parsed["port"] == "15301" and not parsed["query"],
                  "%s/Tsubasa P-Tsubasa-Min: bare link without query" % prefix,
                  "Tsubasa", "mixed")
        elif name == "P-Tsubasa-QUIC":
            check(parsed["password"] == "quic-pass" and
                  parsed["query"].get("look") == "quic" and
                  parsed["query"].get("sni") == "www.example.com" and
                  parsed["query"].get("hello") == "browser",
                  "%s/Tsubasa P-Tsubasa-QUIC: look/sni/hello" % prefix,
                  "Tsubasa", "mixed")
        elif name == "U-Tsubasa":
            check(parsed["password"] == "ts:pass@word" and
                  parsed["host"] == "tsubasa-uri.example.com" and
                  parsed["query"].get("look") == "quic" and
                  parsed["query"].get("sni") == "uri-sni.example.com" and
                  parsed["query"].get("hello") == "browser" and
                  parsed["query"].get("also") ==
                  "192.0.2.1,192.0.2.2:15301",
                  "%s/Tsubasa U-Tsubasa: round-trip query fields" % prefix,
                  "Tsubasa", "mixed")
        elif name == "U-Tsubasa-Obfs":
            check(parsed["password"] == "ts-uri-pass" and
                  parsed["query"].get("obfs") == "tls" and
                  "look" not in parsed["query"],
                  "%s/Tsubasa U-Tsubasa-Obfs: obfs=tls round-trip" % prefix,
                  "Tsubasa", "mixed")
        elif name == "U-Tsubasa-IPv6":
            check(parsed["host"] == "2001:db8::1" and
                  parsed["port"] == "15302" and
                  parsed["password"] == "ts-v6-pass" and
                  parsed["query"].get("transport") == "faketcp-auto",
                  "%s/Tsubasa U-Tsubasa-IPv6: bracketed host + transport "
                  "round-trip" % prefix, "Tsubasa", "mixed")
        elif name == "U-Tsubasa-Legacy":
            check(parsed["query"].get("transport") == "tcp" and
                  parsed["query"].get("look") == "quic" and
                  parsed["query"].get("sni") == "legacy-sni.example.com",
                  "%s/Tsubasa U-Tsubasa-Legacy: transport + remapped look "
                  "round-trip" % prefix, "Tsubasa", "mixed")
        elif name == "P-Tsubasa-Ports":
            # range ports and renew-flows have no link representation
            check(parsed["query"].get("look") == "quic" and
                  parsed["query"].get("sni") ==
                  "www.example.com,www.example.org" and
                  "ports" not in parsed["query"] and
                  "renew-flows" not in parsed["query"],
                  "%s/Tsubasa P-Tsubasa-Ports: range ports/renew-flows "
                  "omitted from link" % prefix, "Tsubasa", "mixed")
        elif name == "U-Tsubasa-Ports":
            check(parsed["query"].get("ports") == "443,8443" and
                  parsed["port"] == "443",
                  "%s/Tsubasa U-Tsubasa-Ports: plain ports round-trip"
                  % prefix, "Tsubasa", "mixed")


def check_singbox_source_clash(text):
    print("\n[singbox-src] ssh/snell outbounds recovered from a sing-box "
          "JSON source")
    proxies = clash_proxies(text)

    entry = proxies.get("S-SSH")
    check(entry is not None, "singbox-src/SSH: S-SSH exported",
          "SSH", "clash")
    if entry is not None:
        expect_fields(entry, {
            "type": "ssh",
            "server": "ssh.example.com",
            "port": 2222,
            "username": "ssh-user",
            "password": "ssh-pass",
            "private-key": "ssh-private-key-blob",
            "private-key-passphrase": "ssh-key-pass",
        }, "clash", "SSH", "S-SSH")
        check(name_present(text, "ssh-ed25519 AAAA-SSH-HOSTKEY"),
              "singbox-src/SSH: host-key preserved", "SSH", "clash")
        check(name_present(text, "ssh-ed25519-algo-only"),
              "singbox-src/SSH: host-key-algorithms preserved", "SSH", "clash")

    entry = proxies.get("S-Snell")
    check(entry is not None, "singbox-src/Snell: S-Snell exported",
          "Snell", "clash")
    if entry is not None:
        expect_fields(entry, {
            "type": "snell",
            "server": "snell.example.com",
            "port": 8388,
            "version": 4,
            "psk": "snell-psk",
            "obfs-opts.mode": "http",
            "obfs-opts.host": "snell-obfs.example.com",
        }, "clash", "Snell", "S-Snell")

    # Naive outbounds are representable in Clash/mihomo.
    naive_expected = {
        "N-Naive": {"type": "naive", "server": "naive.example.com",
                    "port": 8443, "username": "naive-user",
                    "password": "naive-pass",
                    "sni": "naive-sni.example.com",
                    "insecure-concurrency": 4,
                    "extra-headers": "X-Singbox: one",
                    "udp-over-tcp": True,
                    "udp-over-tcp-version": 2,
                    "ca": "SINGBOX-CA-PEM",
                    "ech-opts.enable": True,
                    "ech-opts.config": "RUNIQ09ORklH",
                    "ech-opts.query-server-name": "ech-src.example.com"},
        "N-Naive-QUIC": {"type": "naive", "protocol": "quic",
                         "username": "naive-quic-user",
                         "password": "naive-quic-pass"},
        "N-Naive-PassOnly": {"type": "naive", "username": None,
                             "password": "naive-only-pass"},
        "N-Naive-IPv6": {"type": "naive", "server": "2001:db8::1",
                         "port": 8443},
    }
    for sample, fields in naive_expected.items():
        entry = proxies.get(sample)
        check(entry is not None,
              "singbox-src/Naive: %s exported" % sample, "Naive", "clash")
        if entry is not None:
            expect_fields(entry, fields, "clash", "Naive", sample)


# ---------------------------------------------------------------------------
# Matrix / report
# ---------------------------------------------------------------------------

def print_matrix():
    print("\n" + "=" * 100)
    print("Coverage matrix (protocol x target)")
    print("=" * 100)
    header = "%-11s" % "protocol"
    for target in TARGETS:
        header += " %-*s" % (TARGET_WIDTH[target], target)
    print(header)
    print("-" * len(header))
    for proto in PROTOCOLS:
        line = "%-11s" % proto
        for target in TARGETS:
            state = RESULTS.get((proto, target))
            if target not in SUPPORT[proto]:
                cell = "N/A" if state is not None and state["fail"] == 0 \
                    else ("FAIL" if state is not None else "?")
            elif state is None:
                cell = "-"
            elif state["fail"]:
                cell = "FAIL"
            elif state["xfail"]:
                cell = "XFAIL"
            else:
                cell = "PASS"
            line += " %-*s" % (TARGET_WIDTH[target], cell)
        print(line)
    print("-" * len(header))
    print("PASS = all documented fields match | XFAIL = known bug pinned | "
          "N/A = target has no such protocol (expected)")


def print_bugs():
    if not XFAILS:
        print("\nNo known-bug xfails were triggered.")
        return
    print("\n" + "=" * 100)
    print("Implementation bugs exposed by this suite")
    print("=" * 100)
    counts = {}
    for bug_id, _label in XFAILS:
        counts[bug_id] = counts.get(bug_id, 0) + 1
    for bug_id in BUG_ORDER:
        if bug_id not in counts:
            continue
        title, location = None, None
        for bid, btitle, bloc in BUGS:
            if bid == bug_id:
                title, location = btitle, bloc
                break
        print("%-4s (%d checks) %s" % (bug_id, counts[bug_id], title))
        print("     at %s" % location)
    print("\nxfail details:")
    for bug_id, label in XFAILS:
        print("  [%s] %s" % (bug_id, label))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",
                        default=os.environ.get(
                            "SUBCONVERTER_BIN",
                            os.path.join(REPO_ROOT, "build", "subconverter")),
                        help="path to the built subconverter binary")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary work directory")
    parser.add_argument("--strict", action="store_true",
                        help="treat known-bug xfails as failures")
    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        sys.stderr.write("binary not found: %s\n" % args.binary)
        return 2

    # Work inside the repo scratch dir: on some hosts the freshly built
    # binary is denied writes under the system %TEMP% (EACCES) while the
    # repo tree stays writable, and tmp/ is already gitignored.
    scratch = os.path.join(REPO_ROOT, "tmp")
    os.makedirs(scratch, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="sc_proto_", dir=scratch)
    global CURRENT_WORKDIR
    CURRENT_WORKDIR = workdir
    try:
        setup_workdir(workdir)
        print("workdir: %s" % workdir)
        print("binary : %s" % args.binary)
        log = run_generator(workdir, args.binary)
        print("generator log: %d lines" % len(log.splitlines()))

        texts = {}
        for _section, target, path, _source in ARTIFACTS:
            texts[path] = read_text(os.path.join(workdir, path))

        clash = clash_proxies(texts["out_clash.yaml"])
        clash_uri = clash_proxies(texts["out_clash_uri.yaml"])
        check_clash(clash, clash_uri)
        check_surge(texts["out_surge.conf"], "surge")
        check_surge(texts["out_surfboard.conf"], "surfboard")
        check_loon(texts["out_loon.conf"])
        check_quanx(texts["out_quanx.conf"])
        check_quanx_source(texts["out_quanx_src.conf"])
        check_loon_source(texts["out_loon_src.conf"])
        check_singbox(texts["out_singbox.json"])
        check_singbox_naive(texts["out_naive_singbox.json"])
        check_singbox_naive(texts["out_naive_src_singbox.json"],
                            prefix="singbox-src", expect_http=False)
        check_mellow(texts["out_mellow.conf"])
        check_sssub(texts["out_sssub.txt"])
        check_mixed(texts["out_mixed.txt"])
        check_mixed_naive(texts["out_naive_mixed.txt"])
        check_mixed_naive(texts["out_naive_src_mixed.txt"],
                          prefix="mixed-src", expect_http=False)
        check_naive_clash_uri(texts["out_naive_clash.yaml"])
        check_naive_clash_source(texts["out_naive_clash_src.yaml"])
        check_naive_clash_singbox(texts["out_naive_clash_src_singbox.json"])
        check_singbox_source_clash(texts["out_singbox_src_clash.yaml"])
        check_tsubasa_clash(texts["out_tsubasa_clash.yaml"])
        check_tsubasa_clash_uri(texts["out_tsubasa_uri_clash.yaml"])
        check_tsubasa_mixed(texts["out_tsubasa_mixed.txt"], "tsubasa-clash-src")
        check_tsubasa_mixed(texts["out_tsubasa_uri_mixed.txt"], "tsubasa-uri")

        # Unsupported protocol x target pairs: the node must not appear.
        absence_text = {
            "clash": texts["out_clash.yaml"],
            "surge": texts["out_surge.conf"],
            "surfboard": texts["out_surfboard.conf"],
            "loon": texts["out_loon.conf"],
            "quanx": texts["out_quanx.conf"],
            "singbox": texts["out_singbox.json"],
            "mellow": texts["out_mellow.conf"],
            "sssub": texts["out_sssub.txt"],
            "mixed": texts["out_mixed.txt"],
        }
        print("\n[absence] unsupported protocol x target (expected N/A)")
        for target in TARGETS:
            for proto in PROTOCOLS:
                if target in SUPPORT[proto]:
                    continue
                names = YAML_SAMPLES.get(proto)
                if not names:
                    continue    # URI-only protocol, swept separately below
                check_absent(names, absence_text[target], proto, target)

        print("\n[absence] naive nodes on targets without the protocol")
        for _section, target, path, source in ARTIFACTS:
            if source != NAIVE_SUB or target in SUPPORT["Naive"]:
                continue
            check_absent(NAIVE_SAMPLE_NAMES, texts[path], "Naive", target)

        print("\n[absence] tsubasa nodes on targets without the protocol")
        for _section, target, path, source in ARTIFACTS:
            if source not in (TSUBASA_SUB, TSUBASA_CLASH_SOURCE_NAME):
                continue
            if target in SUPPORT["Tsubasa"]:
                continue
            check_absent(TSUBASA_SAMPLE_NAMES, texts[path], "Tsubasa", target)
    finally:
        if args.keep:
            print("kept workdir: %s" % workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    print_matrix()
    print_bugs()

    print("\nChecks: %d  failures: %d  xfails: %d" % (
        CHECKS, len(FAILURES), len(XFAILS)))
    if FAILURES:
        print("RESULT: FAIL")
        return 1
    if args.strict and XFAILS:
        print("RESULT: FAIL (strict: known bugs count as failures)")
        return 1
    print("RESULT: PASS (known bugs are tracked as xfail)")
    return 0


CURRENT_WORKDIR = ""

if __name__ == "__main__":
    sys.exit(main())
