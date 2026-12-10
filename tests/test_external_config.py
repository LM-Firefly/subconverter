#!/usr/bin/env python3
"""End-to-end test: external TOML config drives sing-box groups and rules.

The external config content deliberately contains a plain line with a
``: `` sequence inside a quoted regex (``(?: LIMITED)``).  yaml-cpp rejects
such content when the loader first tries to read the file as YAML, and a
shared try block used to skip the TOML branch entirely, silently dropping
every ``[[custom_groups]]`` and ``[[rulesets]]`` entry.  The config must
still load as TOML: groups must appear as sing-box outbounds, ruleset rules
must reference them, and the ``[]MATCH`` pseudo-ruleset must set
``route.final``.

Only the Python standard library is used. Run with:
    python3 tests/test_external_config.py [--binary build/subconverter] [--keep]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAILURES = []
CHECKS = 0


def check(condition, label, detail=""):
    global CHECKS
    CHECKS += 1
    if condition:
        print("  PASS  " + label)
    else:
        message = "  FAIL  " + label
        if detail:
            message += "\n        " + detail.replace("\n", "\n        ")
        print(message)
        FAILURES.append(label)


def write_text(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


PREF_TOML = """version = 1

[common]
api_mode = false

[node_pref]

[ruleset]
enabled = false
overwrite_original_rules = true

[managed_config]
[surge_external_proxy]
[emojis]
[template]
[server]
[advanced]
"""

NODES_YAML = """proxies:
  - name: Node1
    type: ss
    server: 192.0.2.1
    port: 8388
    cipher: aes-256-gcm
    password: pass-one
  - name: Node2
    type: ss
    server: 192.0.2.2
    port: 8388
    cipher: aes-256-gcm
    password: pass-two
"""

BASE_SINGBOX = """{
  "log": {"level": "info"},
  "outbounds": [
    {"type": "direct", "tag": "DIRECT"},
    {"type": "block", "tag": "REJECT"}
  ],
  "route": {"rules": []}
}
"""

ADBLOCK_LIST = """# local ruleset fixtures
DOMAIN-SUFFIX,ads.example.com
DOMAIN-KEYWORD,adserver
IP-CIDR,198.51.100.0/24
"""

# The rename_node regex carries a ': ' inside '(?: LIMITED)'; yaml-cpp treats
# this plain-scalar line as an illegal map value.  TOML parsing must still run.
EXTERNAL_CONFIG = """version = 1

[custom]
enable_rule_generator = true
overwrite_original_rules = true
singbox_rule_base = "base_singbox.json"

[[node_pref.rename_node]]
match = "(?: LIMITED) | 机场推荐: dafei"
replace = ""

[[custom_groups]]
name = "SUB1"
type = "select"
rule = ["Node1", "Node2"]

[[custom_groups]]
name = "⛔️ 广告服务"
type = "select"
rule = ["Node1"]

[[custom_groups]]
name = "🚧 终末策略"
type = "select"
rule = ["[]DIRECT"]

[[rulesets]]
group = "⛔️ 广告服务"
ruleset = "adblock.list"
type = "surge-ruleset"
interval = 3600

[[rulesets]]
group = "🚧 终末策略"
ruleset = "[]MATCH"
"""

GENERATE_INI = """[external]
path=out_singbox.json
target=singbox
url=sub.yaml
config=external_config.toml
udp=true
"""


def setup_workdir(workdir):
    os.makedirs(workdir, exist_ok=True)
    write_text(os.path.join(workdir, "pref.toml"), PREF_TOML)
    write_text(os.path.join(workdir, "sub.yaml"), NODES_YAML)
    write_text(os.path.join(workdir, "base_singbox.json"), BASE_SINGBOX)
    write_text(os.path.join(workdir, "adblock.list"), ADBLOCK_LIST)
    write_text(os.path.join(workdir, "external_config.toml"), EXTERNAL_CONFIG)
    write_text(os.path.join(workdir, "generate.ini"), GENERATE_INI)
    os.makedirs(os.path.join(workdir, "template"), exist_ok=True)


def run_generator(workdir, binary):
    result = subprocess.run(
        [binary, "-f", os.path.join(workdir, "pref.toml"), "-g"],
        cwd=workdir, capture_output=True, text=True, timeout=180,
    )
    log = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError("generator exited with %d\n%s" %
                           (result.returncode, log[-4000:]))
    return log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=os.path.join(REPO_ROOT, "build", "subconverter.exe"),
                        help="path to the built subconverter binary")
    parser.add_argument("--keep", action="store_true", help="keep the temporary work directory")
    args = parser.parse_args()

    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        print("subconverter binary not found: " + binary)
        return 2

    workdir = tempfile.mkdtemp(prefix="subconverter-external-config-")
    print("work directory: " + workdir)

    try:
        setup_workdir(workdir)
        log = run_generator(workdir, binary)
        check("Load external configuration failed" not in log,
              "external TOML config loads despite yaml-cpp rejection", log[-2000:])

        with open(os.path.join(workdir, "out_singbox.json"), "r",
                  encoding="utf-8-sig") as handle:
            doc = json.load(handle)

        tags = [outbound.get("tag") for outbound in doc.get("outbounds", [])]
        for group in ("SUB1", "⛔️ 广告服务", "🚧 终末策略"):
            check(group in tags, "custom group '%s' exported as outbound" % group)

        by_tag = {outbound.get("tag"): outbound for outbound in doc.get("outbounds", [])}
        sub1 = by_tag.get("SUB1", {})
        check(sub1.get("type") == "selector"
              and set(sub1.get("outbounds", [])) == {"Node1", "Node2"},
              "SUB1 is a selector over both subscription nodes", json.dumps(sub1, ensure_ascii=False))

        ad_rules = [rule for rule in doc.get("route", {}).get("rules", [])
                    if rule.get("outbound") == "⛔️ 广告服务"]
        check(len(ad_rules) == 1,
              "local ruleset produces one rule for '⛔️ 广告服务'", str(ad_rules))
        ad_rule = ad_rules[0] if ad_rules else {}
        check("ads.example.com" in ad_rule.get("domain_suffix", []),
              "ruleset DOMAIN-SUFFIX reaches the generated rule", str(ad_rule)[:600])
        check("adserver" in ad_rule.get("domain_keyword", []),
              "ruleset DOMAIN-KEYWORD reaches the generated rule", str(ad_rule)[:600])
        check("198.51.100.0/24" in ad_rule.get("ip_cidr", []),
              "ruleset IP-CIDR reaches the generated rule", str(ad_rule)[:600])

        check(doc.get("route", {}).get("final") == "🚧 终末策略",
              "[]MATCH sets route.final to the configured group",
              str(doc.get("route", {}).get("final")))
    except Exception as error:  # noqa: BLE001 - report and keep artifacts
        print("\nERROR: %s" % error)
        FAILURES.append("unexpected error")
    finally:
        if args.keep or FAILURES:
            print("\nwork directory kept: " + workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    print("\n%d checks, %d failure(s)" % (CHECKS, len(FAILURES)))
    if FAILURES:
        for failure in FAILURES:
            print("  - " + failure)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
