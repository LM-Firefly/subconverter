#!/usr/bin/env python3
"""End-to-end tests for policy group icon support.

Formats and their real icon syntax:
    Clash (mihomo) : proxy-group field   ``icon: <url>``
    Surge          : group parameter     ``icon-url=<url>``  (Surge Mac 6.5.0+)
    Loon           : group parameter     ``img-url=<url>``
    QuantumultX    : policy parameter    ``img-url=<url>``

What is covered:
    1. TOML custom_groups icon -> native emission for all four targets,
       plus same-format base-config inheritance for all four targets.
    2. Custom group definitions in backtick (INI) syntax: ``icon=``,
       ``icon-url=``, ``img-url=`` and ``!!ICON=``, quoted values, URLs with
       query strings, and icon parameters in non-final positions.
    3. Cross-dialect base configs: a Surge base using ``img-url`` regenerated
       as Loon, a Loon base using ``icon-url`` regenerated as Surge, QuanX
       accepting ``icon-url``, Clash accepting ``img-url``.
    4. Round-trip: generator output is fed back as the base config for the
       same target; the icon must survive unchanged. A Surge output is also
       used directly as a Loon base and vice versa (A -> B -> A).
    5. Legacy YAML preference custom groups (``icon:`` key).
    6. Server endpoint ``/surge2clash``: Surge ``[Proxy Group]`` icons and
       groups survive conversion into Clash (and a later regeneration).
    7. Shipped example configs (``base/pref.example.*``, snippets, base
       templates): they load, and the icon syntax they document really works.

Only the Python standard library is used. Run with:
    python3 tests/test_group_icon.py [--binary build/subconverter] [--keep]

The script creates all files in a temporary directory, starts the built
binary in generator/server mode, inspects the produced artifacts and reports
a pass/fail summary. Exit code is non-zero when any check fails.
"""

import argparse
import base64
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Two minimal Shadowsocks nodes; the subscription file must be base64 encoded.
NODES = (
    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@www.example.com:1080#NodeA\n"
    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@www.example.org:1080#NodeB\n"
)
SUB_B64 = base64.b64encode(NODES.encode()).decode()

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


def read_text(path):
    with open(path, "r", encoding="utf-8-sig") as handle:
        return handle.read()


def write_text(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def url_safe_b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode()


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def find_line(text, prefix):
    """Return the first line starting with prefix (after lstrip), or ''."""
    for line in text.splitlines():
        if line.strip().startswith(prefix):
            return line.strip()
    return ""


def clash_group_block(text, name):
    """Return the lines of one block-style proxy group definition."""
    lines = text.splitlines()
    header = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped in ('- name: ' + name, '- name: "' + name + '"', "- name: '" + name + "'"):
            header = index
            break
    if header is None:
        return ""
    block = [lines[header]]
    for line in lines[header + 1:]:
        stripped = line.strip()
        if stripped.startswith("- name:"):
            break
        if line and not line.startswith("    ") and not line.startswith("  -"):
            break
        block.append(line)
    return "\n".join(block)


def base_clash(icon_field="icon", icon_url="https://example.com/icons/base-clash.png"):
    return (
        "port: 7890\n"
        "socks-port: 7891\n"
        "mode: rule\n"
        "log-level: info\n"
        "proxies: []\n"
        "proxy-groups:\n"
        "  - name: Base Group\n"
        "    type: select\n"
        "    proxies:\n"
        "      - DIRECT\n"
        '    %s: "%s"\n' % (icon_field, icon_url)
        + "rules:\n"
        "  - MATCH,DIRECT\n"
    )


def base_ini(icon_key, icon_url, header="Proxy Group"):
    return (
        "[General]\n"
        "loglevel = notify\n"
        "\n"
        "[%s]\n"
        "Base Group = select, DIRECT, %s=%s\n"
        "\n"
        "[Rule]\n"
        "FINAL,DIRECT\n" % (header, icon_key, icon_url)
    )


def base_quanx(icon_key, icon_url):
    return (
        "[general]\n"
        "network_check_url=http://www.gstatic.com/generate_204\n"
        "\n"
        "[policy]\n"
        "static=Base Group, direct, %s=%s\n"
        "\n"
        "[filter_local]\n"
        "final, direct\n"
        "\n"
        "[server_local]\n" % (icon_key, icon_url)
    )


def toml_pref(clash_base="base_clash.yaml", surge_base="base_surge.conf",
              loon_base="base_loon.conf", quanx_base="base_quanx.conf",
              custom_groups=""):
    return (
        "version = 1\n"
        "\n"
        "[common]\n"
        "api_mode = false\n"
        'clash_rule_base = "%s"\n'
        'surge_rule_base = "%s"\n'
        'loon_rule_base = "%s"\n'
        'quanx_rule_base = "%s"\n'
        "\n"
        "[node_pref]\n"
        "clash_use_new_field_name = true\n"
        "\n"
        "[managed_config]\n"
        "[surge_external_proxy]\n"
        "[emojis]\n"
        "[ruleset]\n"
        "enabled = false\n"
        "overwrite_original_rules = true\n"
        "[template]\n"
        "[server]\n"
        "[advanced]\n"
        "%s" % (clash_base, surge_base, loon_base, quanx_base, custom_groups)
    )


def generate_ini(artifacts):
    """artifacts: list of (section, target, output_path[, extra_dict])."""
    parts = []
    for artifact in artifacts:
        section, target, path = artifact[:3]
        extra = artifact[3] if len(artifact) > 3 else {}
        entries = ["path=" + path, "target=" + target, "url=sub_b64.txt"]
        entries.extend(key + "=" + value for key, value in extra.items())
        parts.append("[" + section + "]\n" + "\n".join(entries) + "\n")
    return "\n".join(parts)


ALL_TARGETS = [
    ("clash", "clash", "out_clash.yaml"),
    ("surge", "surge", "out_surge.conf"),
    ("loon", "loon", "out_loon.conf"),
    ("quanx", "quanx", "out_quanx.conf"),
]

# (target, output file) pairs for runs that use ALL_TARGETS unchanged.
TARGET_OUTPUTS = [(target, path) for _section, target, path in ALL_TARGETS]

NATIVE_ICON_KEY = {
    "clash": "icon",
    "surge": "icon-url",
    "loon": "img-url",
    "quanx": "img-url",
}


def run_generator(workdir, binary, pref_name, artifacts, timeout=120):
    os.makedirs(workdir, exist_ok=True)
    write_text(os.path.join(workdir, "generate.ini"), generate_ini(artifacts))
    env = dict(os.environ)
    result = subprocess.run(
        [binary, "-f", os.path.join(workdir, pref_name), "-g"],
        cwd=workdir, env=env, capture_output=True, text=True, timeout=timeout,
    )
    log = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError(
            "generator exited with %d\n%s" % (result.returncode, log[-4000:]))
    return log


def output_path(workdir, relative):
    return os.path.join(workdir, relative)


def write_common_subscription(workdir):
    os.makedirs(workdir, exist_ok=True)
    write_text(os.path.join(workdir, "sub_b64.txt"), SUB_B64)


def quanx_line(text, group_name):
    """Find a QuantumultX [policy] line for group_name (any policy type)."""
    pattern = re.compile(r"^[A-Za-z0-9_-]+=" + re.escape(group_name) + r",")
    for line in text.splitlines():
        if pattern.match(line.strip()):
            return line.strip()
    return ""


def icon_in_output(text, target, group_name, url):
    """Check that group_name carries url in the target's native syntax."""
    if target == "clash":
        block = clash_group_block(text, group_name)
        return ("icon: " + url) in block or ('icon: "' + url + '"') in block
    if target == "quanx":
        line = quanx_line(text, group_name)
        return ("img-url=" + url) in line
    line = find_line(text, group_name + " = ")
    key = NATIVE_ICON_KEY[target]
    return (key + "=" + url) in line


def group_without_icon(text, target, group_name):
    if target == "clash":
        block = clash_group_block(text, group_name)
        return block, "icon:" not in block
    if target == "quanx":
        line = quanx_line(text, group_name)
        return line, "img-url=" not in line and "icon-url=" not in line
    line = find_line(text, group_name + " = ")
    return line, "img-url=" not in line and "icon-url=" not in line


# ---------------------------------------------------------------------------
# Test 1: TOML custom groups + same-format base inheritance
# ---------------------------------------------------------------------------

TOML_ICON_URL = "https://example.com/icons/toml.png"
BASE_CLASH_URL = "https://example.com/icons/base-clash.png"
BASE_SURGE_URL = "https://example.com/icons/base-surge.png"
BASE_LOON_URL = "https://example.com/icons/base-loon.png"
BASE_QUANX_URL = "https://example.com/icons/base-quanx.png"

TOML_GROUPS = (
    "\n"
    "[[custom_groups]]\n"
    'name = "Icon Group"\n'
    'type = "select"\n'
    'rule = [".*"]\n'
    'icon = "%s"\n'
    "\n"
    "[[custom_groups]]\n"
    'name = "Base Group"\n'
    'type = "select"\n'
    'rule = [".*"]\n'
    "\n"
    "[[custom_groups]]\n"
    'name = "No Icon Group"\n'
    'type = "select"\n'
    'rule = ["LiteralNoSuchNode"]\n' % TOML_ICON_URL
)


def setup_run_toml(workdir):
    write_common_subscription(workdir)
    write_text(os.path.join(workdir, "pref.toml"), toml_pref(custom_groups=TOML_GROUPS))
    write_text(os.path.join(workdir, "base_clash.yaml"), base_clash())
    write_text(os.path.join(workdir, "base_surge.conf"), base_ini("icon-url", BASE_SURGE_URL))
    write_text(os.path.join(workdir, "base_loon.conf"), base_ini("img-url", BASE_LOON_URL))
    write_text(os.path.join(workdir, "base_quanx.conf"), base_quanx("img-url", BASE_QUANX_URL))


def test_toml_and_base_inheritance(workdir, binary):
    print("\n[1] TOML custom_groups icon + same-format base inheritance")
    setup_run_toml(workdir)
    run_generator(workdir, binary, "pref.toml", ALL_TARGETS)

    clash = read_text(output_path(workdir, "out_clash.yaml"))
    surge = read_text(output_path(workdir, "out_surge.conf"))
    loon = read_text(output_path(workdir, "out_loon.conf"))
    quanx = read_text(output_path(workdir, "out_quanx.conf"))

    check(icon_in_output(clash, "clash", "Icon Group", TOML_ICON_URL),
          "clash: custom group TOML icon exported as 'icon:'")
    check(icon_in_output(surge, "surge", "Icon Group", TOML_ICON_URL),
          "surge: custom group TOML icon exported as 'icon-url='")
    check(icon_in_output(loon, "loon", "Icon Group", TOML_ICON_URL),
          "loon: custom group TOML icon exported as 'img-url='")
    check(icon_in_output(quanx, "quanx", "Icon Group", TOML_ICON_URL),
          "quanx: custom group TOML icon exported as 'img-url='")

    check(icon_in_output(clash, "clash", "Base Group", BASE_CLASH_URL),
          "clash: base config icon inherited by regenerated group")
    check(icon_in_output(surge, "surge", "Base Group", BASE_SURGE_URL),
          "surge: base config icon-url inherited by regenerated group")
    check(icon_in_output(loon, "loon", "Base Group", BASE_LOON_URL),
          "loon: base config img-url inherited by regenerated group")
    check(icon_in_output(quanx, "quanx", "Base Group", BASE_QUANX_URL),
          "quanx: base config img-url inherited by regenerated group")

    for text, target in ((clash, "clash"), (surge, "surge"),
                         (loon, "loon"), (quanx, "quanx")):
        block, ok = group_without_icon(text, target, "No Icon Group")
        check(bool(block) and ok,
              "%s: group without icon has no icon emitted" % target)

    # The proxy list of the icon-carrying group must not swallow the sentinel.
    block = clash_group_block(clash, "Icon Group")
    check("NodeA" in block and "NodeB" in block and "!!ICON" not in block,
          "clash: icon is a group field, not a proxy entry")

    return workdir


# ---------------------------------------------------------------------------
# Test 2: INI (backtick) custom group definitions with every spelling
# ---------------------------------------------------------------------------

INI_GROUPS = [
    ("IconA", "select", "!!ICON=https://example.com/icons/a.png"),
    ("IconB", "select", 'icon-url="https://example.com/icons/b.png"'),
    ("IconC", "select", "img-url=https://example.com/i.png?x=1&y=2"),
    ("IconD", "select", "icon=https://example.com/icons/d.png"),
    ("IconE", "url-test", None),  # icon in trailing parameter position
]

INI_ICON_URLS = {
    "IconA": "https://example.com/icons/a.png",
    "IconB": "https://example.com/icons/b.png",
    "IconC": "https://example.com/i.png?x=1&y=2",
    "IconD": "https://example.com/icons/d.png",
    "IconE": "https://example.com/icons/e.png",
}


def ini_groups_argument():
    lines = []
    for name, group_type, token in INI_GROUPS:
        if name == "IconE":
            line = "`".join([
                name, group_type, ".*", "http://www.gstatic.com/generate_204",
                "300", "icon-url=" + INI_ICON_URLS[name],
            ])
        else:
            # A non-empty rule keeps the group definition valid; the icon
            # token follows it and must be stripped before rule parsing.
            line = "`".join([name, group_type, ".*", token])
        lines.append(line)
    return url_safe_b64("@".join(lines))


def test_ini_spellings(workdir, binary):
    print("\n[2] INI custom group spellings (icon=, icon-url=, img-url=, !!ICON=)")
    setup_run_toml_minimal(workdir)
    artifacts = [
        (section, target, path, {"groups": ini_groups_argument()})
        for section, target, path in ALL_TARGETS
    ]
    run_generator(workdir, binary, "pref.toml", artifacts)

    outputs = {
        "clash": read_text(output_path(workdir, "out_clash.yaml")),
        "surge": read_text(output_path(workdir, "out_surge.conf")),
        "loon": read_text(output_path(workdir, "out_loon.conf")),
        "quanx": read_text(output_path(workdir, "out_quanx.conf")),
    }

    for target, text in outputs.items():
        check("!!ICON" not in text and "!!icon" not in text,
              "%s: icon sentinel never leaks into output" % target)
        for name, url in INI_ICON_URLS.items():
            check(icon_in_output(text, target, name, url),
                  "%s: %s exported with %s" % (target, name, NATIVE_ICON_KEY[target]))

    # Quoted value must arrive unquoted.
    surge = outputs["surge"]
    check('icon-url="https://example.com/icons/b.png"' not in surge,
          "surge: surrounding quotes are stripped from icon URL")
    # Query strings must survive untouched.
    check("https://example.com/i.png?x=1&y=2" in outputs["quanx"],
          "quanx: icon URL query string preserved")
    # url-test group keeps its parameters and its icon.
    loon_line = find_line(outputs["loon"], "IconE = ")
    check("url=http://www.gstatic.com/generate_204" in loon_line
          and "img-url=https://example.com/icons/e.png" in loon_line,
          "loon: url-test parameters and icon coexist")


def setup_run_toml_minimal(workdir):
    write_common_subscription(workdir)
    write_text(os.path.join(workdir, "pref.toml"), toml_pref())
    write_text(os.path.join(workdir, "base_clash.yaml"), base_clash())
    write_text(os.path.join(workdir, "base_surge.conf"), base_ini("icon-url", BASE_SURGE_URL))
    write_text(os.path.join(workdir, "base_loon.conf"), base_ini("img-url", BASE_LOON_URL))
    write_text(os.path.join(workdir, "base_quanx.conf"), base_quanx("img-url", BASE_QUANX_URL))


# ---------------------------------------------------------------------------
# Test 3: tolerant cross-dialect base configs
# ---------------------------------------------------------------------------

DIALECT_SURGE_BASE_URL = "https://example.com/icons/loon-style.png"
DIALECT_LOON_BASE_URL = "https://example.com/icons/surge-style.png"
DIALECT_QUANX_BASE_URL = "https://example.com/icons/quanx-icon-url.png"
DIALECT_CLASH_BASE_URL = "https://example.com/icons/clash-img-url.png"


def test_cross_dialect_bases(workdir, binary):
    print("\n[3] Cross-dialect base configs (icon-url <-> img-url)")
    write_common_subscription(workdir)
    write_text(os.path.join(workdir, "pref.toml"), toml_pref(custom_groups=(
        "\n"
        "[[custom_groups]]\n"
        'name = "Base Group"\n'
        'type = "select"\n'
        'rule = [".*"]\n'
    )))
    # Surge target with a Loon-style (img-url) base line.
    write_text(os.path.join(workdir, "base_surge.conf"),
               base_ini("img-url", DIALECT_SURGE_BASE_URL))
    # Loon target with a Surge-style (icon-url) base line.
    write_text(os.path.join(workdir, "base_loon.conf"),
               base_ini("icon-url", DIALECT_LOON_BASE_URL))
    # QuantumultX accepts icon-url as well.
    write_text(os.path.join(workdir, "base_quanx.conf"),
               base_quanx("icon-url", DIALECT_QUANX_BASE_URL))
    # Clash accepts img-url as well.
    write_text(os.path.join(workdir, "base_clash.yaml"),
               base_clash(icon_field="img-url", icon_url=DIALECT_CLASH_BASE_URL))

    run_generator(workdir, binary, "pref.toml", ALL_TARGETS)

    surge = read_text(output_path(workdir, "out_surge.conf"))
    loon = read_text(output_path(workdir, "out_loon.conf"))
    quanx = read_text(output_path(workdir, "out_quanx.conf"))
    clash = read_text(output_path(workdir, "out_clash.yaml"))

    check(icon_in_output(surge, "surge", "Base Group", DIALECT_SURGE_BASE_URL),
          "surge: img-url from base becomes canonical icon-url")
    check(icon_in_output(loon, "loon", "Base Group", DIALECT_LOON_BASE_URL),
          "loon: icon-url from base becomes canonical img-url")
    check(icon_in_output(quanx, "quanx", "Base Group", DIALECT_QUANX_BASE_URL),
          "quanx: icon-url fallback in base is understood")
    check(icon_in_output(clash, "clash", "Base Group", DIALECT_CLASH_BASE_URL),
          "clash: img-url fallback in base becomes canonical icon:")


# ---------------------------------------------------------------------------
# Test 4: round-trip using real generator outputs
# ---------------------------------------------------------------------------

def test_roundtrip(workdir, binary, first_run_dir):
    print("\n[4] Round-trip: generated output used as base config")
    write_common_subscription(workdir)
    # Custom group without an icon: the icon must come from the base config,
    # which is the output of test 1.
    write_text(os.path.join(workdir, "pref.toml"), toml_pref(custom_groups=(
        "\n"
        "[[custom_groups]]\n"
        'name = "Icon Group"\n'
        'type = "select"\n'
        'rule = [".*"]\n'
    )))
    for name in ("out_clash.yaml", "out_surge.conf", "out_loon.conf", "out_quanx.conf"):
        shutil.copyfile(os.path.join(first_run_dir, name), os.path.join(workdir, name))
    os.replace(os.path.join(workdir, "out_clash.yaml"), os.path.join(workdir, "base_clash.yaml"))
    os.replace(os.path.join(workdir, "out_surge.conf"), os.path.join(workdir, "base_surge.conf"))
    os.replace(os.path.join(workdir, "out_loon.conf"), os.path.join(workdir, "base_loon.conf"))
    os.replace(os.path.join(workdir, "out_quanx.conf"), os.path.join(workdir, "base_quanx.conf"))

    run_generator(workdir, binary, "pref.toml", ALL_TARGETS)

    clash = read_text(output_path(workdir, "out_clash.yaml"))
    surge = read_text(output_path(workdir, "out_surge.conf"))
    loon = read_text(output_path(workdir, "out_loon.conf"))
    quanx = read_text(output_path(workdir, "out_quanx.conf"))

    check(icon_in_output(clash, "clash", "Icon Group", TOML_ICON_URL),
          "clash round-trip: icon survives base-config reload")
    check(icon_in_output(surge, "surge", "Icon Group", TOML_ICON_URL),
          "surge round-trip: icon survives base-config reload")
    check(icon_in_output(loon, "loon", "Icon Group", TOML_ICON_URL),
          "loon round-trip: icon survives base-config reload")
    check(icon_in_output(quanx, "quanx", "Icon Group", TOML_ICON_URL),
          "quanx round-trip: icon survives base-config reload")

    # Cross-format: use the Surge output as a Loon base and vice versa.
    cross_dir = os.path.join(workdir, "cross")
    os.makedirs(cross_dir)
    write_common_subscription(cross_dir)
    # Reuse test 1 outputs, which are no longer present here; regenerate from
    # the same definitions through the round-trip outputs copied above.
    shutil.copyfile(os.path.join(workdir, "out_surge.conf"),
                    os.path.join(cross_dir, "out_surge.conf"))
    shutil.copyfile(os.path.join(workdir, "out_loon.conf"),
                    os.path.join(cross_dir, "out_loon.conf"))
    os.replace(os.path.join(cross_dir, "out_surge.conf"),
               os.path.join(cross_dir, "base_loon.conf"))
    os.replace(os.path.join(cross_dir, "out_loon.conf"),
               os.path.join(cross_dir, "base_surge.conf"))
    write_text(os.path.join(cross_dir, "pref.toml"), toml_pref(custom_groups=(
        "\n"
        "[[custom_groups]]\n"
        'name = "Icon Group"\n'
        'type = "select"\n'
        'rule = [".*"]\n'
    )))
    run_generator(cross_dir, binary, "pref.toml", [
        ("surge", "surge", "cross_surge.conf"),
        ("loon", "loon", "cross_loon.conf"),
    ])
    cross_surge = read_text(os.path.join(cross_dir, "cross_surge.conf"))
    cross_loon = read_text(os.path.join(cross_dir, "cross_loon.conf"))
    check(icon_in_output(cross_loon, "loon", "Icon Group", TOML_ICON_URL),
          "A->B: Surge output used as Loon base keeps the icon (img-url)")
    check(icon_in_output(cross_surge, "surge", "Icon Group", TOML_ICON_URL),
          "A->B: Loon output used as Surge base keeps the icon (icon-url)")


# ---------------------------------------------------------------------------
# Test 5: legacy YAML preference custom groups
# ---------------------------------------------------------------------------

YAML_ICON_URL = "https://example.com/icons/yaml.png"


def test_yaml_pref(workdir, binary):
    print("\n[5] Legacy YAML preference custom groups")
    write_common_subscription(workdir)
    write_text(os.path.join(workdir, "pref.yml"), (
        "common:\n"
        "  api_mode: false\n"
        "  clash_rule_base: base_clash.yaml\n"
        "  surge_rule_base: base_surge.conf\n"
        "  loon_rule_base: base_loon.conf\n"
        "  quanx_rule_base: base_quanx.conf\n"
        "\n"
        "node_pref:\n"
        "  clash_use_new_field_name: true\n"
        "\n"
        "ruleset:\n"
        "  enabled: false\n"
        "\n"
        "proxy_groups:\n"
        "  custom_proxy_group:\n"
        '  - {name: "Icon Group", type: select, rule: [".*"], icon: "%s"}\n'
        "\n"
        "template:\n"
        '  template_path: ""\n' % YAML_ICON_URL
    ))
    write_text(os.path.join(workdir, "base_clash.yaml"), base_clash())
    write_text(os.path.join(workdir, "base_surge.conf"), base_ini("icon-url", BASE_SURGE_URL))
    write_text(os.path.join(workdir, "base_loon.conf"), base_ini("img-url", BASE_LOON_URL))
    write_text(os.path.join(workdir, "base_quanx.conf"), base_quanx("img-url", BASE_QUANX_URL))

    run_generator(workdir, binary, "pref.yml", ALL_TARGETS)

    outputs = {
        "clash": read_text(output_path(workdir, "out_clash.yaml")),
        "surge": read_text(output_path(workdir, "out_surge.conf")),
        "loon": read_text(output_path(workdir, "out_loon.conf")),
        "quanx": read_text(output_path(workdir, "out_quanx.conf")),
    }
    for target, text in outputs.items():
        check(icon_in_output(text, target, "Icon Group", YAML_ICON_URL),
              "%s: YAML pref 'icon:' key reaches native output" % target)


# ---------------------------------------------------------------------------
# Test 6: /surge2clash full-config conversion
# ---------------------------------------------------------------------------

S2C_ICON_URL = "https://example.com/icons/s2c.png"


def wait_for_server(port, timeout=20.0, process=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError("server process exited early with code %s" % process.returncode)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start listening on port %d" % port)


def test_surge2clash(workdir, binary):
    print("\n[6] /surge2clash conversion keeps groups and icons")
    os.makedirs(workdir, exist_ok=True)
    write_text(os.path.join(workdir, "surge_full.conf"), (
        "[General]\n"
        "loglevel = notify\n"
        "\n"
        "[Proxy]\n"
        "NodeA = ss, www.example.com, 1080, encrypt-method=chacha20-ietf-poly1305, "
        "password=password\n"
        "\n"
        "[Proxy Group]\n"
        "MyGroup = select, NodeA, DIRECT, icon-url=%s\n"
        "\n"
        "[Rule]\n"
        "FINAL,DIRECT\n" % S2C_ICON_URL
    ))
    write_text(os.path.join(workdir, "base_clash_server.yaml"), (
        "port: 7890\n"
        "mode: rule\n"
        "proxies: []\n"
        "proxy-groups: []\n"
        "rules: []\n"
    ))
    port = free_port()
    write_text(os.path.join(workdir, "pref.toml"), (
        "version = 1\n"
        "\n"
        "[common]\n"
        "api_mode = false\n"
        'clash_rule_base = "base_clash_server.yaml"\n'
        "\n"
        "[node_pref]\n"
        "clash_use_new_field_name = true\n"
        "\n"
        "[managed_config]\n"
        "[surge_external_proxy]\n"
        "[emojis]\n"
        "[ruleset]\n"
        "enabled = false\n"
        "[template]\n"
        "[server]\n"
        'listen = "127.0.0.1"\n'
        "port = %d\n"
        "[advanced]\n" % port
    ))

    process = subprocess.Popen(
        [binary, "-f", os.path.join(workdir, "pref.toml")],
        cwd=workdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        wait_for_server(port, process=process)
        request_url = "http://127.0.0.1:%d/surge2clash?link=surge_full.conf" % port
        with urllib.request.urlopen(request_url, timeout=30) as response:
            body = response.read().decode("utf-8-sig")
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()

    check("proxy-groups:" in body, "surge2clash: group section present", body[-1500:])
    block = clash_group_block(body, "MyGroup")
    check(bool(block), "surge2clash: group is not dropped", body[-1500:])
    check("icon: " + S2C_ICON_URL in block,
          "surge2clash: icon-url parsed into clash icon field", block)
    check("NodeA" in block and "DIRECT" in block,
          "surge2clash: group members preserved", block)
    check(re.search(r"proxies:\s*\n\s*-\s*\{?name: NodeA", body) is not None
          or "name: NodeA" in body,
          "surge2clash: proxy definitions preserved")

    # Regenerate Clash with the converted document as base config.
    chain_dir = os.path.join(workdir, "chain")
    os.makedirs(chain_dir)
    write_common_subscription(chain_dir)
    write_text(os.path.join(chain_dir, "base_clash_chain.yaml"), body)
    write_text(os.path.join(chain_dir, "pref.toml"), toml_pref(
        clash_base="base_clash_chain.yaml",
        custom_groups=(
            "\n"
            "[[custom_groups]]\n"
            'name = "MyGroup"\n'
            'type = "select"\n'
            'rule = [".*"]\n'
        ),
    ))
    # Unused base files referenced by the generated pref.
    write_text(os.path.join(chain_dir, "base_surge.conf"), base_ini("icon-url", BASE_SURGE_URL))
    write_text(os.path.join(chain_dir, "base_loon.conf"), base_ini("img-url", BASE_LOON_URL))
    write_text(os.path.join(chain_dir, "base_quanx.conf"), base_quanx("img-url", BASE_QUANX_URL))

    run_generator(chain_dir, binary, "pref.toml", [
        ("clash", "clash", "out_chain.yaml"),
    ])
    chain = read_text(os.path.join(chain_dir, "out_chain.yaml"))
    check(icon_in_output(chain, "clash", "MyGroup", S2C_ICON_URL),
          "surge2clash: converted icon survives a Clash regeneration")


# ---------------------------------------------------------------------------
# Test 7: icon syntax documented in the shipped example configs
# ---------------------------------------------------------------------------

def test_documentation_examples(workdir, binary):
    print("\n[7] Shipped example configs: documented icon syntax works")
    base_dir = os.path.join(REPO_ROOT, "base")

    # The shipped preference examples must keep loading as a whole.
    for name, marker in (
        ("pref.example.toml", "Load preference settings in TOML format completed."),
        ("pref.example.yml", "Load preference settings in YAML format completed."),
        ("pref.example.ini", "Unable to load preference settings as INI"),
    ):
        result = subprocess.run(
            [binary, "-f", os.path.join(base_dir, name), "-g",
             "--artifact", "__missing_example__"],
            cwd=base_dir, capture_output=True, text=True, timeout=120,
        )
        log = result.stdout + result.stderr
        if name.endswith(".ini"):
            check(marker not in log, name + ": loads as INI", log[-1200:])
        else:
            check(marker in log, name + ": loads as " + name.rsplit(".", 1)[1].upper(),
                  log[-1200:])
        check("not found in generator settings" in log,
              name + ": reaches the artifact stage", log[-1200:])

    # (a) The three backtick spellings commented in pref.example.ini.
    ini_text = read_text(os.path.join(base_dir, "pref.example.ini"))
    documented_lines = []
    for line in ini_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(";custom_proxy_group=") and re.search(
                r"`(?:icon|icon-url|img-url)=", stripped):
            documented_lines.append(stripped.split("=", 1)[1])
    check(len(documented_lines) == 3,
          "pref.example.ini documents icon=, icon-url= and img-url=",
          "\n".join(documented_lines))
    if len(documented_lines) == 3:
        proxy_icon = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Proxy.png"
        for index, documented in enumerate(documented_lines):
            # One run per spelling: custom groups with the same name collapse
            # to a single entry in the Clash generator, so they cannot share
            # one output file.
            spelling = re.search(
                r"`((?:icon|icon-url|img-url)=)", documented).group(1)
            ini_work = os.path.join(workdir, "ini_doc_%d" % index)
            setup_run_toml_minimal(ini_work)
            run_generator(ini_work, binary, "pref.toml", [
                (section, target, path,
                 {"groups": url_safe_b64(documented)})
                for section, target, path in ALL_TARGETS
            ])
            for target, path in TARGET_OUTPUTS:
                text = read_text(output_path(ini_work, path))
                check(icon_in_output(text, target, "Proxy", proxy_icon),
                      "%s: INI example %s is exported" % (target, spelling))
                check("!!ICON" not in text,
                      "%s: INI example %s leaks no token" % (target, spelling))

    # (b) The TOML custom_groups icon key commented in pref.example.toml.
    toml_text = read_text(os.path.join(base_dir, "pref.example.toml"))
    match = re.search(r'^# icon = "([^"]+)"', toml_text, re.M)
    check(match is not None, "pref.example.toml documents a custom_groups icon key")
    if match:
        toml_url = match.group(1)
        toml_work = os.path.join(workdir, "toml_docs")
        setup_run_toml_minimal(toml_work)
        write_text(os.path.join(toml_work, "pref.toml"), toml_pref(custom_groups=(
            "\n"
            "[[custom_groups]]\n"
            'name = "Doc Icon Group"\n'
            'type = "select"\n'
            'rule = [".*"]\n'
            'icon = "%s"\n' % toml_url
        )))
        run_generator(toml_work, binary, "pref.toml", ALL_TARGETS)
        for target, path in TARGET_OUTPUTS:
            text = read_text(output_path(toml_work, path))
            check(icon_in_output(text, target, "Doc Icon Group", toml_url),
                  "%s: TOML example icon key produces a native icon" % target)

    # (c) The YAML custom_proxy_group icon example in pref.example.yml.
    yaml_text = read_text(os.path.join(base_dir, "pref.example.yml"))
    match = re.search(
        r'^#\s*(- \{name: Proxy, type: select, rule: \["\.\*"\], icon: "[^"]+"\})',
        yaml_text, re.M)
    check(match is not None, "pref.example.yml documents a custom_proxy_group icon")
    if match:
        yaml_line = match.group(1)
        yaml_url = re.search(r'icon: "([^"]+)"', yaml_line).group(1)
        yaml_work = os.path.join(workdir, "yaml_docs")
        setup_run_toml_minimal(yaml_work)
        write_text(os.path.join(yaml_work, "pref.yml"), (
            "common:\n"
            "  api_mode: false\n"
            "  clash_rule_base: base_clash.yaml\n"
            "  surge_rule_base: base_surge.conf\n"
            "  loon_rule_base: base_loon.conf\n"
            "  quanx_rule_base: base_quanx.conf\n"
            "\n"
            "node_pref:\n"
            "  clash_use_new_field_name: true\n"
            "\n"
            "ruleset:\n"
            "  enabled: false\n"
            "\n"
            "proxy_groups:\n"
            "  custom_proxy_group:\n"
            "    %s\n" % yaml_line
        ))
        run_generator(yaml_work, binary, "pref.yml", ALL_TARGETS)
        for target, path in TARGET_OUTPUTS:
            text = read_text(output_path(yaml_work, path))
            check(icon_in_output(text, target, "Proxy", yaml_url),
                  "%s: YAML example icon key produces a native icon" % target)

    # (d) The base templates carry icon examples as comments; they must not
    # break template rendering or generation.
    tpl_work = os.path.join(workdir, "templates")
    os.makedirs(tpl_work)
    for name in ("all-base.tpl", "surge.conf", "loon.conf", "quanx.conf"):
        shutil.copyfile(os.path.join(base_dir, "base", name),
                        os.path.join(tpl_work, name))
    write_common_subscription(tpl_work)
    write_text(os.path.join(tpl_work, "pref.toml"), toml_pref(
        clash_base="all-base.tpl", surge_base="all-base.tpl",
        loon_base="all-base.tpl", quanx_base="all-base.tpl",
        custom_groups=(
            "\n"
            "[[custom_groups]]\n"
            'name = "♻️ 自动选择"\n'
            'type = "select"\n'
            'rule = [".*"]\n'
        )))
    run_generator(tpl_work, binary, "pref.toml", ALL_TARGETS)
    quanx_tpl = read_text(output_path(tpl_work, "out_quanx.conf"))
    check("img-url=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/"
          "Auto.png" in quanx_tpl,
          "all-base.tpl: QuanX img-url example is parsed and inherited")

    write_text(os.path.join(tpl_work, "pref_standalone.toml"), toml_pref(
        clash_base="all-base.tpl", surge_base="surge.conf",
        loon_base="loon.conf", quanx_base="quanx.conf",
        custom_groups=(
            "\n"
            "[[custom_groups]]\n"
            'name = "♻️ 自动选择"\n'
            'type = "select"\n'
            'rule = [".*"]\n'
        )))
    run_generator(tpl_work, binary, "pref_standalone.toml", [
        ("surge", "surge", "tpl_surge.conf"),
        ("loon", "loon", "tpl_loon.conf"),
        ("quanx", "quanx", "tpl_quanx.conf"),
    ])
    for name, label in (("tpl_surge.conf", "surge.conf"),
                        ("tpl_loon.conf", "loon.conf"),
                        ("tpl_quanx.conf", "quanx.conf")):
        text = read_text(os.path.join(tpl_work, name))
        check("♻️ 自动选择" in text,
              "%s: base template with icon example still generates" % label)
    check("img-url=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/"
          "Auto.png" in read_text(os.path.join(tpl_work, "tpl_quanx.conf")),
          "quanx.conf: existing img-url example is parsed and inherited")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=os.path.join(REPO_ROOT, "build", "subconverter"),
                        help="path to the built subconverter binary")
    parser.add_argument("--keep", action="store_true", help="keep the temporary work directory")
    args = parser.parse_args()

    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        print("subconverter binary not found: " + binary)
        print("build it first, e.g.:")
        print("  cmake -S . -B build -DFORCE_STATIC_DEPS=OFF")
        print("  cmake --build build -j")
        return 2

    root = tempfile.mkdtemp(prefix="subconverter-group-icon-")
    print("work directory: " + root)

    try:
        test_toml_and_base_inheritance(os.path.join(root, "toml"), binary)
        test_ini_spellings(os.path.join(root, "ini"), binary)
        test_cross_dialect_bases(os.path.join(root, "dialect"), binary)
        test_roundtrip(os.path.join(root, "roundtrip"), binary,
                       os.path.join(root, "toml"))
        test_yaml_pref(os.path.join(root, "yaml"), binary)
        test_surge2clash(os.path.join(root, "s2c"), binary)
        test_documentation_examples(os.path.join(root, "docs"), binary)
    except Exception as error:  # noqa: BLE001 - report and keep artifacts
        print("\nERROR: %s" % error)
        FAILURES.append("unexpected error")
    finally:
        if args.keep or FAILURES:
            print("\nwork directory kept: " + root)
        else:
            shutil.rmtree(root, ignore_errors=True)

    print("\n%d checks, %d failure(s)" % (CHECKS, len(FAILURES)))
    if FAILURES:
        for failure in FAILURES:
            print("  - " + failure)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
