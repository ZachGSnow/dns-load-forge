"""Named targets: where to send the traffic and how to judge what comes back.

A resolver is not just an address.  What counts as a failure depends on what the
resolver is *meant* to do: a family-safe public resolver is not expected to block
ads, a public resolver correctly answers NXDOMAIN for ``corp.local``, and OpenDNS
signals a block by returning an address on its block page rather than NXDOMAIN.
Scoring all of them with one rulebook produces false findings in every direction,
so each target carries its own:

``kind``
    ``appliance`` (default) -- a filter in front of your own network.  Internal
    names such as ``_ldap._tcp.corp.local`` are expected to resolve.
    ``public`` -- a shared cloud resolver.  Internal names are expected to be
    NXDOMAIN, and load above :data:`PUBLIC_QPS_LIMIT` needs an explicit override.
``blocks``
    The categories this target is expected to block.  Traffic for the other block
    categories is still sent (it is realistic) but reported, not judged.
``sinkhole_ips`` / ``sinkhole_cidrs``
    Addresses that mean "blocked" for this target, in addition to ``0.0.0.0``.
``transport``
    ``udp`` (default), ``tcp``, ``tls`` (DNS over TLS) or ``https`` (DNS over
    HTTPS), with ``tls_name`` (the certificate's name, when ``server`` is an
    address) and ``doh_path``.  ``"url": "https://dns.example/dns-query"`` sets
    all three at once.  ``ca_file`` trusts an appliance's own CA.

Targets live in a ``targets.json`` file, which the dashboard's Targets page can
add to and remove from; a few well-known public filters are built in as starting
points, over plain DNS and encrypted.  Built-in presets describe published
behaviour and should be checked against the service's current documentation
before you rely on a verdict.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from .spec import CATEGORY_EXPECTED, DEFAULT_PORTS, TRANSPORT_LABELS, TRANSPORTS, Category, RunConfig, endpoint_label
from .transports import is_loopback, parse_doh_url

__all__ = [
    "Target",
    "BUILTIN_TARGETS",
    "BLOCK_CATEGORIES",
    "PUBLIC_QPS_LIMIT",
    "PUBLIC_RESOLVERS",
    "PUBLIC_RESOLVER_NAMES",
    "TARGET_KINDS",
    "DEFAULT_TARGETS_FILE",
    "DASHBOARD_FIELDS",
    "MAX_SAVED_TARGETS",
    "is_public_resolver",
    "targets_file",
    "load_targets",
    "find_target",
    "adhoc_target",
    "public_target_problem",
    "dashboard_target",
    "save_target",
    "remove_saved_target",
    "saved_target_names",
]

TARGET_KINDS = ("appliance", "public")

#: Above this rate a ``public`` target needs ``--allow-public-target``.  A shared
#: cloud resolver is somebody else's infrastructure.
PUBLIC_QPS_LIMIT = 100.0

#: Resolvers that belong to somebody else.  A load test against these is abuse of a
#: third party's infrastructure, gets the source IP null-routed, and tells you
#: nothing about your own appliance, so it takes an explicit override.
PUBLIC_RESOLVERS = frozenset(
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6", "77.88.8.8",
        "94.140.14.14", "94.140.15.15", "76.76.2.0", "185.228.168.9", "156.154.70.1",
        # The filtered variants of the same services.
        "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "208.67.222.123", "208.67.220.123",
        "9.9.9.10", "9.9.9.11", "149.112.112.10", "149.112.112.11", "94.140.14.15", "94.140.15.16",
    }
)

#: The same services by the names their DoH and DoT certificates carry, so the
#: guard holds when a run is aimed at a URL rather than an address.
PUBLIC_RESOLVER_NAMES = frozenset(
    {
        "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
        "security.cloudflare-dns.com", "family.cloudflare-dns.com", "dns.quad9.net",
        "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com",
        "doh.familyshield.opendns.com", "dns.adguard-dns.com", "family.adguard-dns.com",
        "unfiltered.adguard-dns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
    }
)


def is_public_resolver(server: str, tls_name: str = "") -> bool:
    """A well-known public resolver, by address or by certificate name."""
    return server in PUBLIC_RESOLVERS or server.lower() in PUBLIC_RESOLVER_NAMES or tls_name.lower() in PUBLIC_RESOLVER_NAMES

BLOCK_CATEGORIES: tuple[str, ...] = tuple(
    category for category, expect in CATEGORY_EXPECTED.items() if expect == "block"
)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:+()/-]{0,62}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


@dataclass
class Target:
    name: str
    server: str
    #: ``None`` means the transport's usual port: 53, 853 for DoT, 443 for DoH.
    port: int | None = None
    kind: str = "appliance"
    #: Categories expected to be blocked.  ``None`` means all of them.
    blocks: list[str] | None = None
    sinkhole_ips: list[str] = field(default_factory=list)
    sinkhole_cidrs: list[str] = field(default_factory=list)
    notes: str = ""
    builtin: bool = False
    #: How the traffic travels: one of :data:`~dnsloadforge.spec.TRANSPORTS`.
    transport: str = "udp"
    #: The certificate's name for DoT and DoH when ``server`` is an address.
    tls_name: str = ""
    doh_path: str = "/dns-query"
    #: A PEM bundle of the CAs to trust for this target's certificate.
    ca_file: str = ""

    def __post_init__(self) -> None:
        self.validate()

    # -- validation ---------------------------------------------------------

    def validate(self) -> None:
        if not isinstance(self.name, str) or not _NAME_RE.match(self.name):
            raise ValueError(
                f"invalid target name {self.name!r}: use 1-63 letters, digits, spaces or . _ : + ( ) / -"
            )
        host = str(self.server).strip()
        if not host:
            raise ValueError(f"target {self.name!r} has no server address")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _HOST_RE.match(host):
                raise ValueError(f"target {self.name!r}: {host!r} is not an IP address or hostname") from None
        self.server = host
        self.transport = str(self.transport).strip().lower()
        if self.transport not in TRANSPORTS:
            raise ValueError(f"target {self.name!r}: transport must be one of {', '.join(TRANSPORTS)}")
        try:
            self.port = DEFAULT_PORTS[self.transport] if self.port is None else int(self.port)
        except (TypeError, ValueError):
            raise ValueError(f"target {self.name!r}: port must be a number") from None
        if not 1 <= self.port <= 65535:
            raise ValueError(f"target {self.name!r}: port {self.port} is out of range")
        if self.transport == "http" and not is_loopback(host):
            raise ValueError(
                f"target {self.name!r}: DNS over plain HTTP is for rehearsing on this machine only; use https"
            )
        self.tls_name = str(self.tls_name).strip().lower()
        if self.tls_name and not _HOST_RE.match(self.tls_name):
            raise ValueError(f"target {self.name!r}: tls_name {self.tls_name!r} is not a hostname")
        if not _PATH_RE.match(self.doh_path):
            raise ValueError(f"target {self.name!r}: doh_path {self.doh_path!r} must be a path such as /dns-query")
        if self.kind not in TARGET_KINDS:
            raise ValueError(f"target {self.name!r}: kind must be one of {', '.join(TARGET_KINDS)}")
        if self.blocks is not None:
            unknown = [c for c in self.blocks if c not in BLOCK_CATEGORIES]
            if unknown:
                raise ValueError(
                    f"target {self.name!r}: unknown block categories {unknown}; "
                    f"valid values are {', '.join(BLOCK_CATEGORIES)}"
                )
        for ip in self.sinkhole_ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise ValueError(f"target {self.name!r}: {ip!r} is not an IP address") from None
        for cidr in self.sinkhole_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise ValueError(f"target {self.name!r}: {cidr!r} is not a network") from None

    # -- scoring ------------------------------------------------------------

    def expectations(self) -> dict[str, str]:
        """Per-category overrides: block categories this target is not expected to
        block become ``unknown`` (reported, never judged)."""
        if self.blocks is None:
            return {}
        return {c: "unknown" for c in BLOCK_CATEGORIES if c not in self.blocks}

    @property
    def is_public(self) -> bool:
        return self.kind == "public"

    @property
    def endpoint(self) -> str:
        """Where the traffic goes, as reports show it (``tls://dns.quad9.net:853 (9.9.9.9)``)."""
        return endpoint_label(self.transport, self.server, self.port, self.tls_name, self.doh_path)

    def apply(self, config: RunConfig) -> RunConfig:
        """A copy of ``config`` aimed at this target and scored by its rules.  How
        hard to check certificates, how many connections to open and which HTTP
        version DoH speaks stay the run's; a target's own CA file wins over the
        run's."""
        return replace(
            config,
            server=self.server,
            port=self.port,
            transport=self.transport,
            tls_name=self.tls_name,
            doh_path=self.doh_path,
            ca_file=self.ca_file or config.ca_file,
            target_name=self.name,
            expectations=self.expectations(),
            sinkhole_cidrs=tuple(self.sinkhole_cidrs),
            sinkhole_ips=tuple(dict.fromkeys([*config.sinkhole_ips, *self.sinkhole_ips])),
            ignore_internal=self.is_public,
        )

    # -- serialisation ------------------------------------------------------

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "server": self.server,
            "port": self.port,
            "kind": self.kind,
            "blocks": list(self.blocks) if self.blocks is not None else list(BLOCK_CATEGORIES),
            "sinkhole_ips": list(self.sinkhole_ips),
            "sinkhole_cidrs": list(self.sinkhole_cidrs),
            "notes": self.notes,
            "builtin": self.builtin,
            "transport": self.transport,
            "transport_label": TRANSPORT_LABELS[self.transport],
            "tls_name": self.tls_name,
            "doh_path": self.doh_path,
            "ca_file": self.ca_file,
            "endpoint": self.endpoint,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Target":
        if not isinstance(data, dict):
            raise ValueError("a target must be a JSON object")
        name = data.get("name", "")
        blocks = data.get("blocks")
        if blocks is not None and not isinstance(blocks, list):
            raise ValueError(f"target {name!r}: blocks must be a list")
        transport = str(data.get("transport", "udp")).lower()
        server = data.get("server", "")
        port = data.get("port")
        tls_name = str(data.get("tls_name", ""))
        doh_path = str(data.get("doh_path", "/dns-query"))
        if data.get("url"):
            # "url" is the DoH endpoint as services publish it; "server" may still
            # name the address to connect to, so the lookup of the host is not
            # left to the filter being tested.
            try:
                transport, host, url_port, doh_path = parse_doh_url(str(data["url"]))
            except ValueError as exc:
                raise ValueError(f"target {name!r}: {exc}") from None
            server = server or host
            port = url_port if port is None else port
            if transport == "https" and not tls_name:
                tls_name = host
        return cls(
            name=name,
            server=server,
            port=port,
            kind=str(data.get("kind", "appliance")).lower(),
            blocks=list(blocks) if blocks is not None else None,
            sinkhole_ips=[str(x) for x in data.get("sinkhole_ips", [])],
            sinkhole_cidrs=[str(x) for x in data.get("sinkhole_cidrs", [])],
            notes=str(data.get("notes", "")),
            transport=transport,
            tls_name=tls_name,
            doh_path=doh_path,
            ca_file=str(data.get("ca_file", "")),
        )


# ---------------------------------------------------------------------------
# built-in presets
# ---------------------------------------------------------------------------

#: Well-known public filtering resolvers.  They describe each service's published
#: behaviour at the time of writing; treat them as a starting point.  The OpenDNS
#: block-page network was observed in live answers (``146.112.61.x``).
#:
#: The encrypted presets connect to the resolver's address and check the
#: certificate's name, so finding the server never depends on the DNS being
#: tested.  Each one answered on 2026-11-26, and the DoH presets over HTTP/2 as
#: well on 2026-12-02 (Quad9's DoH speaks nothing else).
BUILTIN_TARGETS: tuple[Target, ...] = (
    Target(
        name="OpenDNS FamilyShield",
        server="208.67.222.123",
        kind="public",
        blocks=["block_adult", "block_phishing", "block_malware"],
        sinkhole_cidrs=["146.112.61.0/24"],
        notes="Blocks adult content, phishing and malware by returning a block-page address. Does not block ads.",
        builtin=True,
    ),
    Target(
        name="OpenDNS FamilyShield over DoH",
        server="208.67.222.123",
        transport="https",
        tls_name="doh.familyshield.opendns.com",
        kind="public",
        blocks=["block_adult", "block_phishing", "block_malware"],
        sinkhole_cidrs=["146.112.61.0/24"],
        notes="FamilyShield over DNS over HTTPS (doh.familyshield.opendns.com). Compare it with the plain "
        "FamilyShield target to see whether encrypted DNS is filtered the same way.",
        builtin=True,
    ),
    Target(
        name="Cloudflare Security",
        server="1.1.1.2",
        kind="public",
        blocks=["block_malware", "block_phishing"],
        notes="Cloudflare 1.1.1.2 blocks malware and phishing. Answers 0.0.0.0 for blocked names.",
        builtin=True,
    ),
    Target(
        name="Cloudflare Family",
        server="1.1.1.3",
        kind="public",
        blocks=["block_malware", "block_phishing", "block_adult"],
        notes="Cloudflare 1.1.1.3 blocks malware, phishing and adult content.",
        builtin=True,
    ),
    Target(
        name="Cloudflare Family over DoT",
        server="1.1.1.3",
        transport="tls",
        tls_name="family.cloudflare-dns.com",
        kind="public",
        blocks=["block_malware", "block_phishing", "block_adult"],
        notes="Cloudflare 1.1.1.3 over DNS over TLS, as Android's Private DNS uses it.",
        builtin=True,
    ),
    Target(
        name="Cloudflare Family over DoH",
        server="1.1.1.3",
        transport="https",
        tls_name="family.cloudflare-dns.com",
        kind="public",
        blocks=["block_malware", "block_phishing", "block_adult"],
        notes="Cloudflare 1.1.1.3 over DNS over HTTPS, as a browser uses it "
        "(https://family.cloudflare-dns.com/dns-query).",
        builtin=True,
    ),
    Target(
        name="Quad9",
        server="9.9.9.9",
        kind="public",
        blocks=["block_malware", "block_phishing"],
        notes="Quad9 blocks malicious domains with NXDOMAIN. Does not block ads or adult content.",
        builtin=True,
    ),
    Target(
        name="Quad9 over DoT",
        server="9.9.9.9",
        transport="tls",
        tls_name="dns.quad9.net",
        kind="public",
        blocks=["block_malware", "block_phishing"],
        notes="Quad9 over DNS over TLS, as Android's Private DNS uses it.",
        builtin=True,
    ),
    Target(
        name="Quad9 over DoH",
        server="9.9.9.9",
        transport="https",
        tls_name="dns.quad9.net",
        kind="public",
        blocks=["block_malware", "block_phishing"],
        notes="Quad9 over DNS over HTTPS, as a browser uses it (https://dns.quad9.net/dns-query). "
        "It speaks HTTP/2 only.",
        builtin=True,
    ),
    Target(
        name="Google Public DNS (unfiltered baseline)",
        server="8.8.8.8",
        kind="public",
        blocks=[],
        notes="No filtering. Use as a baseline to see what an unfiltered resolver looks like.",
        builtin=True,
    ),
    Target(
        name="Google Public DNS over DoH (unfiltered)",
        server="8.8.8.8",
        transport="https",
        tls_name="dns.google",
        kind="public",
        blocks=[],
        notes="No filtering, over DNS over HTTPS (https://dns.google/dns-query): the latency baseline for "
        "encrypted DNS.",
        builtin=True,
    ),
)


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------


#: The targets file a run reads unless ``--targets`` names another, in the folder
#: it runs from: beside the executable when it is double-clicked.
DEFAULT_TARGETS_FILE = "targets.json"


def targets_file(path: str | Path | None = None) -> Path:
    """The targets file for ``--targets path``: that file, or the default."""
    return Path(path) if path is not None else Path(DEFAULT_TARGETS_FILE)


def load_targets(path: str | Path | None = None) -> list[Target]:
    """Built-in presets plus any targets in ``path``.

    A target in the file replaces a preset of the same name.  A missing default
    file is not an error; a missing or malformed *explicit* file is, because
    silently ignoring ``--targets mine.json`` would aim the run somewhere else.
    """
    merged: dict[str, Target] = {t.name.lower(): t for t in BUILTIN_TARGETS}

    explicit = path is not None
    file = targets_file(path)
    if file.exists():
        _, entries = _read_targets_file(file)
        for entry in entries:
            target = Target.from_dict(entry)
            merged[target.name.lower()] = target
    elif explicit:
        raise ValueError(f"targets file not found: {file}")

    return list(merged.values())


def _read_targets_file(file: Path) -> tuple[object, list]:
    """The file as parsed and its list of entries, or ``(None, [])`` when there is
    no file.  A byte order mark, which Windows editors and PowerShell can write, is
    accepted."""
    if not file.exists():
        return None, []
    try:
        data = json.loads(file.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read targets file {file}: {exc}") from exc
    entries = data.get("targets") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError(f"{file}: expected a list of targets or an object with a 'targets' list")
    return data, list(entries)


def find_target(name: str, targets: list[Target]) -> Target:
    """Look a target up by name, case-insensitively, with a helpful error.

    A part of a name will do when it fits one target (``quad9 dot``: every word
    in the name).  When it fits a service and its encrypted variants
    (``familyshield``), it means the plain one, as it did before there were any.
    """
    wanted = name.strip().lower()
    for target in targets:
        if target.name.lower() == wanted:
            return target
    words = wanted.split()
    matches = [t for t in targets if wanted in t.name.lower()] or [
        t for t in targets if words and all(word in t.name.lower() for word in words)
    ]
    if len(matches) == 1:
        return matches[0]
    plain = [t for t in matches if t.transport == "udp"]
    if len(plain) == 1:
        return plain[0]
    if matches:
        raise ValueError(f"{name!r} fits several targets: {', '.join(t.name for t in matches)}")
    known = ", ".join(t.name for t in targets)
    raise ValueError(f"unknown target {name!r}; known targets: {known}")


_SHORT_TRANSPORT = {"tcp": "TCP", "tls": "DoT", "https": "DoH", "http": "DoH"}


def adhoc_target(
    server: str,
    port: int | None = None,
    kind: str = "appliance",
    *,
    transport: str = "udp",
    tls_name: str = "",
    doh_path: str = "/dns-query",
) -> Target:
    """A target for a bare ``--server`` address, scored with the default rulebook."""
    port = DEFAULT_PORTS.get(transport, 53) if port is None else port
    name = f"{server}:{port}"
    if transport in _SHORT_TRANSPORT:
        name = f"{tls_name or server}:{port} {_SHORT_TRANSPORT[transport]}"
    return Target(
        name=name[:63], server=server, port=port, kind=kind, transport=transport, tls_name=tls_name, doh_path=doh_path
    )


def public_target_problem(target: Target, qps: float, allow: bool) -> str:
    """The reason a run against ``target`` should not start, or ``""``.

    A well-known public resolver is guarded whatever kind its entry declares, as
    the command line's preflight guards it, so calling one an appliance in a
    targets file does not lift the limit for a run started from the dashboard.
    """
    guarded = target.is_public or is_public_resolver(target.server, target.tls_name)
    if not guarded or allow or qps <= PUBLIC_QPS_LIMIT:
        return ""
    return (
        f"{target.name} ({target.server}) is a public resolver, not your own appliance. Driving it at "
        f"{qps:,.0f} qps is load on a third party's shared infrastructure and tells you little about "
        f"your own filter. Lower --qps to {PUBLIC_QPS_LIMIT:g} or below, rehearse with --mock, or pass "
        f"--allow-public-target if you are authorised to test this service."
    )


# ---------------------------------------------------------------------------
# saving from the dashboard
# ---------------------------------------------------------------------------

#: The most targets the dashboard keeps in a targets file: far more than a
#: comparison can use, and a bound on what a runaway page could write.
MAX_SAVED_TARGETS = 200

#: What the dashboard may set on a target it saves.  ``ca_file`` is not among them:
#: which file on this machine to trust is for the targets file itself to say, not
#: for a web page.
DASHBOARD_FIELDS = (
    "name", "server", "url", "port", "transport", "tls_name", "doh_path",
    "kind", "blocks", "sinkhole_ips", "sinkhole_cidrs", "notes",
)

_NOTES_LIMIT = 500

_NEW_FILE_COMMENT = (
    "Your own targets. The dashboard's Targets page adds and removes entries here, and you can edit "
    "this file by hand too: targets.example.json shows every field. A target here replaces a built-in "
    "preset of the same name."
)


def dashboard_target(fields: dict) -> Target:
    """A target from the dashboard's form, checked as a file entry is and more
    strictly: only :data:`DASHBOARD_FIELDS`, each of the right type, and a
    well-known public resolver only as a public one, so its NXDOMAIN for internal
    names is not scored as a failure."""
    if not isinstance(fields, dict):
        raise ValueError("send the target as a JSON object")
    unknown = sorted(set(fields) - set(DASHBOARD_FIELDS))
    if "ca_file" in unknown:
        raise ValueError("a CA file is set in the targets file itself, not from the dashboard")
    if unknown:
        raise ValueError(f"unknown target fields: {', '.join(unknown)}")
    for key in ("name", "server", "url", "transport", "tls_name", "doh_path", "kind", "notes"):
        if key in fields and not isinstance(fields[key], str):
            raise ValueError(f"{key} must be text")
    port = fields.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int)):
        raise ValueError("port must be a whole number")
    for key in ("blocks", "sinkhole_ips", "sinkhole_cidrs"):
        value = fields.get(key)
        if value is not None and not (isinstance(value, list) and all(isinstance(item, str) for item in value)):
            raise ValueError(f"{key} must be a list of text")
    # Blank optional text means "not given", as an empty form field does.
    cleaned: dict = {}
    for key, value in fields.items():
        if isinstance(value, str):
            value = value.strip()
            if not value and key not in ("name", "server"):
                continue
        elif isinstance(value, list):
            value = [item.strip() for item in value if item.strip()]
        cleaned[key] = value
    if len(cleaned.get("notes", "")) > _NOTES_LIMIT:
        raise ValueError(f"notes are limited to {_NOTES_LIMIT} characters")
    target = Target.from_dict(cleaned)
    if target.blocks is not None:
        # Every category is the default, which also covers any added later.
        chosen = [category for category in BLOCK_CATEGORIES if category in target.blocks]
        target.blocks = None if len(chosen) == len(BLOCK_CATEGORIES) else chosen
    target.sinkhole_ips = list(dict.fromkeys(target.sinkhole_ips))
    target.sinkhole_cidrs = list(dict.fromkeys(target.sinkhole_cidrs))
    if not target.is_public and is_public_resolver(target.server, target.tls_name):
        raise ValueError(
            f"{target.tls_name or target.server} is a well-known public resolver: add it as a public resolver, "
            "so its NXDOMAIN for internal names is not counted against it"
        )
    return target


def _file_entry(target: Target) -> dict:
    """A saved target as the file holds it: what it needs, in the order a person
    reads it."""
    entry: dict = {"name": target.name, "server": target.server, "port": target.port}
    if target.transport != "udp":
        entry["transport"] = target.transport
    if target.transport in ("tls", "https", "http") and target.tls_name:
        entry["tls_name"] = target.tls_name
    if target.transport in ("https", "http"):
        entry["doh_path"] = target.doh_path
    entry["kind"] = target.kind
    if target.blocks is not None:
        entry["blocks"] = list(target.blocks)
    if target.sinkhole_ips:
        entry["sinkhole_ips"] = list(target.sinkhole_ips)
    if target.sinkhole_cidrs:
        entry["sinkhole_cidrs"] = list(target.sinkhole_cidrs)
    if target.notes:
        entry["notes"] = target.notes
    return entry


def _write_targets_file(file: Path, data: object, entries: list) -> None:
    """Replace the file in one step, keeping its shape and everything else in it, so
    a failure part way through leaves the old file as it was."""
    if isinstance(data, dict):
        document: object = {**data, "targets": entries}
    elif isinstance(data, list):
        document = entries
    else:
        document = {"_comment": _NEW_FILE_COMMENT, "targets": entries}
    temporary = file.with_name(file.name + ".tmp")
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(document, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        os.replace(temporary, file)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValueError(f"could not save {file}: {exc}") from exc


def save_target(path: str | Path, target: Target) -> None:
    """Add ``target`` to the targets file at ``path``, creating the file if need be.

    Everything already in the file stays as it was.  The file is left alone when it
    already names this target, holds :data:`MAX_SAVED_TARGETS`, or has an entry
    that would not load: adding to it would hide that until the next start.
    """
    file = Path(path)
    data, entries = _read_targets_file(file)
    for entry in entries:
        try:
            existing = Target.from_dict(entry)
        except ValueError as exc:
            raise ValueError(f"{file} has an entry that does not load ({exc}); fix it, then try again") from None
        if existing.name.lower() == target.name.lower():
            raise ValueError(f"{file.name} already has a target named {existing.name!r}")
    if len(entries) >= MAX_SAVED_TARGETS:
        raise ValueError(f"{file.name} already holds {MAX_SAVED_TARGETS} targets; remove some first")
    _write_targets_file(file, data, [*entries, _file_entry(target)])


def remove_saved_target(path: str | Path, name: str) -> bool:
    """Take the target called ``name`` (in any case) out of the targets file at
    ``path``.  Returns whether the file had it; a file that did not is untouched."""
    file = Path(path)
    data, entries = _read_targets_file(file)
    wanted = name.lower()
    kept = [e for e in entries if not (isinstance(e, dict) and str(e.get("name", "")).lower() == wanted)]
    if len(kept) == len(entries):
        return False
    _write_targets_file(file, data, kept)
    return True


def saved_target_names(path: str | Path) -> set[str]:
    """The names, lower-cased, in the targets file at ``path``: none when there is
    no file or it cannot be read."""
    try:
        _, entries = _read_targets_file(Path(path))
    except ValueError:
        return set()
    return {str(e.get("name", "")).lower() for e in entries if isinstance(e, dict)}
