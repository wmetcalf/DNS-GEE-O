#!/usr/bin/env python3
import argparse
import copy
import datetime as dt
import json
import os
import re
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

import whois

try:
    import idna   # IDNA 2008 (RFC 5892 contextual rules); the stdlib 'idna' codec is IDNA 2003 and MAPS the joiners AWAY
except ImportError:   # pragma: no cover — requirements.txt names it; a bare checkout without it refuses the context codepoints
    idna = None
from publicsuffixlist import PublicSuffixList

DDNS_SUFFIX_PROVIDERS = {
    "duckdns": {"duckdns.org"},
    "desec_dedyn": {"dedyn.io"},
    "noip": {"ddns.net"},
    "dynv6": {"dynv6.net"},
    "dynu": {"dynu.net"},
    "changeip": {"changeip.com"},
    "dnsexit": {"dnsexit.com"},
}

DDNS_NS_PATTERNS = {
    "afraid_freedns": [r"^ns[1-4]\.afraid\.org$"],
    "duckdns": [r"^ns[1-9]\.duckdns\.org$"],
    "noip": [r"^ns[1-5]\.no-ip\.com$", r"^nf[1-5]\.no-ip\.com$"],
    "dynu": [r"^ns[0-9]+\.dynu\.com$"],
    "changeip": [r"^ns[1-7]\.changeip\.com$"],
    "desec_dedyn": [r"^ns1\.desec\.io$", r"^ns2\.desec\.org$"],
    "dnsexit": [r"^ns[1-4]\.dnsexit\.com$", r"^pm[12]\.dnsexit\.com$"],
}

_PSL_PRIVATE_OWNER_BY_SUFFIX = None
_PSL_PRIVATE_RULES = None
_PSL = None  # Cached PublicSuffixList instance
_PSL_FILE_MTIME = 0  # Track mtime of external PSL file for auto-reload
_AFRAID_PUBLIC_DOMAINS = None  # Cached set of afraid.org public registration domains

def _get_psl():
    """Get or create cached PublicSuffixList instance.

    If DNSGEEO_PSL_PATH points to a file, use it and reload when it changes.
    Otherwise fall back to the bundled publicsuffixlist package data.
    """
    global _PSL, _PSL_FILE_MTIME, _PSL_PRIVATE_RULES, _PSL_PRIVATE_OWNER_BY_SUFFIX
    psl_path = os.environ.get("DNSGEEO_PSL_PATH", "")
    if psl_path and os.path.exists(psl_path):
        try:
            mtime = os.path.getmtime(psl_path)
        except OSError:
            mtime = 0
        if _PSL is None or mtime != _PSL_FILE_MTIME:
            with open(psl_path, "rb") as f:
                _PSL = PublicSuffixList(f)
            _PSL_FILE_MTIME = mtime
            # Invalidate private rules cache so it reparses from new data
            _PSL_PRIVATE_RULES = None
            _PSL_PRIVATE_OWNER_BY_SUFFIX = None
        return _PSL
    if _PSL is None:
        _PSL = PublicSuffixList()
    return _PSL


def _load_afraid_public_domains():
    """Load afraid.org public registration domains from data file."""
    global _AFRAID_PUBLIC_DOMAINS
    if _AFRAID_PUBLIC_DOMAINS is not None:
        return _AFRAID_PUBLIC_DOMAINS

    lolfsaas = os.getenv("DNSGEEO_LOLFSAAS_DB", "")   # the data directory is dirname of this path (serve_all.sh, data_refresh.py agree)
    candidates = [   # the configured path FIRST, like _get_psl: the image's baked copy always exists in the container and used to win over it
        os.getenv("DNSGEEO_AFRAID_DOMAINS_PATH", ""),
        os.path.join(os.path.dirname(lolfsaas) or "/app/data", "afraid_public_domains.txt") if lolfsaas else "",   # a bare filename means /app/data, as serve_all.sh and data_refresh.py read it — not the CWD   # the relocated data dir: what the image sync writes and the Redis loader reads
        os.path.join(os.path.dirname(__file__), "..", "data", "afraid_public_domains.txt"),
        os.path.join(os.path.dirname(__file__), "data", "afraid_public_domains.txt"),
    ]
    for path in candidates:
        if not path:
            continue
        path = os.path.normpath(path)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    _AFRAID_PUBLIC_DOMAINS = frozenset(
                        _canonical_or_raw(line.strip().lower()) for line in f if line.strip()   # the list carries xn-- entries; the root compared against it is the canonical U-label form
                    )
                return _AFRAID_PUBLIC_DOMAINS
            except (OSError, UnicodeDecodeError):   # a file that is not UTF-8 is no list, not the end of the whole WHOIS batch
                pass

    _AFRAID_PUBLIC_DOMAINS = frozenset()
    return _AFRAID_PUBLIC_DOMAINS


def _canonical_or_raw(name):
    """A list entry in the spelling the canonical root is compared against; an entry IDNA refuses stays as it is."""
    try:
        return canonical_hostname(name)
    except ValueError:
        return name


def is_afraid_public_registration(domain):
    """Check if a domain is hosted under an afraid.org public registration domain.

    Checks whether the domain itself or any parent suffix matches a known
    afraid.org public registration domain.
    """
    domains = _load_afraid_public_domains()
    if not domains:
        return False
    host = normalize_hostname(domain)
    labels = host.split(".")
    # Check each possible parent domain (e.g. for sub.mooo.com: mooo.com, com)
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in domains:
            return True
    return False


def parse_args():
    parser = argparse.ArgumentParser(
        description="WHOIS/RDAP lookup tool with domain age calculation."
    )
    parser.add_argument(
        "--list",
        default="",
        help="Comma-separated list of domains",
    )
    parser.add_argument(
        "--no-whois",
        action="store_true",
        help="Disable WHOIS lookup",
    )
    parser.add_argument(
        "--no-rdap",
        action="store_true",
        help="Disable RDAP lookup",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Timeout in seconds for RDAP HTTP requests",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON",
    )
    parser.add_argument(
        "--cache-path",
        default=None,
        help="Path to cache file",
    )
    parser.add_argument(
        "--cache-ttl-hours",
        type=int,
        default=None,
        help="Cache TTL in hours",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable cache usage",
    )
    parser.add_argument(
        "--psl-private-list",
        action="store_true",
        help="Output PSL private suffix list with owners as JSON and exit",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=_env_int("DNSGEEO_WHOIS_WORKERS", 8),
        help=(
            "Number of parallel workers for RDAP+WHOIS lookups across distinct "
            "root domains (each worker handles one root domain end-to-end). "
            "Defaults to 8 or $DNSGEEO_WHOIS_WORKERS. Set to 1 for the previous "
            "sequential behaviour."
        ),
    )
    parser.add_argument("domains", nargs="*")
    return parser.parse_args()


def normalize_datetime(value):
    if value is None:
        return None
    if isinstance(value, list):
        candidates = [normalize_datetime(v) for v in value if v is not None]
        candidates = [v for v in candidates if v is not None]
        if not candidates:
            return None
        return min(candidates)
    if isinstance(value, dt.datetime):
        return ensure_aware(value)
    if isinstance(value, str):
        return parse_iso_datetime(value)
    return None


def parse_iso_datetime(value):
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(value)
        return ensure_aware(parsed)
    except ValueError:
        return None


def ensure_aware(value):
    if value.tzinfo is not None:
        return value
    return value.replace(tzinfo=dt.timezone.utc)


def psl_owner_from_comment(comment):
    """The organisation named by a PSL private-section comment, or '' when the line is not an owner:
    a section marker, 'Submitted by ...', or a person with an e-mail address. Blocks read
    `// Org : URL` or a bare `// Org`, so the colon is optional (tools/data_refresh.py applies the
    same rule to the redis hash it builds — the two producers of psl_private_owner must agree)."""
    if comment.startswith("===") or "Submitted by" in comment or "@" in comment or "<" in comment:
        return ""
    return (comment.split(":", 1)[0] if ":" in comment else comment).strip()


def load_psl_private_rules():
    global _PSL_PRIVATE_OWNER_BY_SUFFIX, _PSL_PRIVATE_RULES
    if _PSL_PRIVATE_RULES is not None and _PSL_PRIVATE_OWNER_BY_SUFFIX is not None:
        return _PSL_PRIVATE_RULES, _PSL_PRIVATE_OWNER_BY_SUFFIX

    owners = {}
    rules = []
    block_has_owner = False
    # publicsuffixlist stores the PSL data in its package
    import publicsuffixlist
    env_psl_path = os.environ.get("DNSGEEO_PSL_PATH", "")
    if env_psl_path and os.path.exists(env_psl_path):
        psl_path = env_psl_path
    else:
        psl_path = os.path.join(os.path.dirname(publicsuffixlist.__file__), "public_suffix_list.dat")
    try:
        with open(psl_path, "r", encoding="utf-8") as handle:
            in_private = False
            current_owner = ""
            for raw_line in handle:
                line = raw_line.strip()
                if line == "// ===BEGIN PRIVATE DOMAINS===":
                    in_private = True
                    continue
                if line == "// ===END PRIVATE DOMAINS===":
                    break
                if not in_private:
                    continue
                if not line:
                    block_has_owner = False   # a blank line starts a new block: its first eligible comment is the owner
                    continue
                if line.startswith("//"):
                    owner = psl_owner_from_comment(line[2:].strip())
                    if owner and not block_has_owner:
                        current_owner, block_has_owner = owner, True
                    continue
                block_has_owner = False   # a rule line ends the block (the next comment names the next owner)
                rule_raw = line.split()[0]
                is_exception = rule_raw.startswith("!")
                rule_body = rule_raw[1:] if is_exception else rule_raw
                is_wildcard = rule_body.startswith("*.")
                base = rule_body[2:] if is_wildcard else rule_body
                base = base.lstrip(".")
                labels = [p for p in base.split(".") if p]
                if not labels:
                    continue
                if current_owner:
                    owners[base.lower()] = current_owner
                rules.append(
                    {
                        "labels": labels,
                        "wildcard": is_wildcard,
                        "exception": is_exception,
                        "base": base,
                    }
                )
    except OSError:
        owners = {}
        rules = []

    _PSL_PRIVATE_OWNER_BY_SUFFIX = owners
    _PSL_PRIVATE_RULES = rules
    return rules, owners


def private_suffix_info(domain):
    rules, owners = load_psl_private_rules()
    if not rules:
        return "", "", "", False
    labels = [p for p in normalize_hostname(domain).split(".") if p]
    if not labels:
        return "", "", "", False

    best_rule = None
    best_len = 0
    for rule in rules:
        rule_labels = rule["labels"]
        if rule["wildcard"]:
            if len(labels) < len(rule_labels) + 1:
                continue
            if labels[-len(rule_labels) :] != rule_labels:
                continue
            match_len = len(rule_labels) + 1
        else:
            if len(labels) < len(rule_labels):
                continue
            if labels[-len(rule_labels) :] != rule_labels:
                continue
            match_len = len(rule_labels)

        if match_len > best_len:
            best_len = match_len
            best_rule = rule
        elif match_len == best_len and best_rule is not None:
            if rule["exception"] and not best_rule["exception"]:
                best_rule = rule

    if not best_rule:
        return "", "", "", True

    suffix_labels = best_len
    if best_rule["exception"]:
        suffix_labels = max(0, suffix_labels - 1)
    if suffix_labels <= 0:
        return "", "", "", True

    private_suffix = ".".join(labels[-suffix_labels:])
    registrable_labels = suffix_labels + 1
    if len(labels) >= registrable_labels:
        private_sld = ".".join(labels[-registrable_labels:])
    else:
        private_sld = ".".join(labels)
    owner = owners.get(best_rule["base"].lower(), "")
    return private_suffix, private_sld, owner, True


def psl_private_info(domain):
    domain = domain.strip().strip(".")
    if not domain:
        return "", "", "", "", False, False   # SIX, like every other return: the caller unpacks six
    psl = _get_psl()
    public_sld = psl.privatesuffix(domain) or ""
    public_sld = public_sld.strip(".")
    private_suffix, private_sld, private_owner, supported = private_suffix_info(domain)
    is_private = bool(private_suffix)
    return public_sld, private_sld, private_suffix, private_owner, is_private, supported


def load_psl_private_owners():
    _, owners = load_psl_private_rules()
    return owners


def registrable_suffix(registrable_domain):
    if not registrable_domain or "." not in registrable_domain:
        return ""
    return registrable_domain.split(".", 1)[1]


def normalize_hostname(value):
    if not value:
        return ""
    value = value.strip().lower()
    if value.endswith("."):
        value = value[:-1]
    return value


def hostname_endswith_suffix(hostname, suffix):
    host = normalize_hostname(hostname)
    suf = normalize_hostname(suffix)
    return host == suf or host.endswith("." + suf)


def ddns_provider_by_suffix(hostname):
    host = normalize_hostname(hostname)
    for provider, suffixes in DDNS_SUFFIX_PROVIDERS.items():
        for suffix in suffixes:
            if hostname_endswith_suffix(host, suffix):
                return provider
    return None


def ddns_providers_by_ns(name_servers):
    if not name_servers:
        return []
    hits = []
    for provider, patterns in DDNS_NS_PATTERNS.items():
        for pattern in patterns:
            for ns in name_servers:
                if not isinstance(ns, str):
                    continue
                if re.match(pattern, normalize_hostname(ns)):
                    hits.append(provider)
                    break
            else:
                continue
            break
    return sorted(set(hits))


def valid_hostname(name):
    """What may reach RDAP, WHOIS and the shared cache key: letters, digits, combining marks (an IDN
    such as उदाहरण.duckdns.org carries vowel signs that are Unicode MARKS, not word characters — a
    \\w-only rule refused a valid name), the zero-width joiners IDNA allows in context (نامه‌ای), '-',
    '_' and dots, 1..253 characters. The names come from an
    unauthenticated /resolve; 'x#y.com' or 'evil.com/../x' would otherwise be interpolated into the
    RDAP URL and the answer cached under the caller's spelling."""
    if not name or len(name) > 1024:   # a size guard only, not the name bound: 267 codepoints pass the filter and are DELETED by UTS 46, so the caller's spelling may be far longer than the name (the bounds DNS applies are on the A-labels, below)
        return False
    if not all(_hostname_char(c) for c in name):
        return False
    try:   # a name must have ONE canonical form: what is classified, cached and looked up (see canonical_hostname)
        canonical = canonical_hostname(name)
    except ValueError:
        return False
    alabel = _alabel(canonical)   # the bounds DNS applies are on the A-labels (a 17-label CJK name is 70 characters as U-labels and 257 on the wire)
    return len(alabel) <= 253 and all(1 <= len(label) <= 63 for label in alabel.split("."))   # 1..63: an EMPTY label (evil.duckdns..org) is dropped by the PSL matcher but not by the DDNS one, and the row named a domain the caller never sent


def _hostname_char(c):
    """ASCII: letters, digits, '.', '_', '-' only (the argv/URL hazards — '/', '#', '?', '@', ':', space — are all
    ASCII). Non-ASCII: anything but a separator, a control or an unlisted format character; whether it is a
    NAME is canonical_hostname's ruling, and an emoji (category So) is one on the wire (xn--ls8h.la exists)."""
    if c.isascii():
        return c in "._-" or c.isalnum()
    if c in "\u3002\uff0e\uff61":   # the ideographic/fullwidth full stops UTS 46 maps to '.': a label boundary is the caller's dot, never a mapping's
        return False
    return c in _IDNA_CONTEXT or not unicodedata.category(c).startswith(("Z", "C"))


def canonical_hostname(name):
    """The ONE spelling every other step works on. The invariant, stated once so it is not re-derived: a Unicode
    spelling that is a name and its A-label canonicalise identically; an xn-- label that is the A-label of NO valid
    name (bad punycode, a non-canonical or refused decode) is an opaque ASCII label, its own name on the wire,
    never answered as another and never voided. UTS 46 mapping (case, width, ignorables) then IDNA 2008, back
    to U-labels. `evil.ｄuckdns.org` (fullwidth d) and `evil.xn--90amc.xn--p1acf` are then the names the PSL
    private rules and the DDNS suffix table are written in — the raw spelling matched neither and was answered
    'not private' with duckdns.org's registrar, and 267 ignorable codepoints each minted a fresh cache key for one
    A-label. The caller's spelling stays in the answer's `domain`. Raises ValueError for a Unicode label IDNA
    refuses; an xn-- label it refuses is kept opaque, as above."""
    labels = [_canonical_label(label) for label in name.split(".")]
    if any("." in label for label in labels):   # a mapping must never move a label boundary
        raise ValueError("a label maps to more than one label")
    return ".".join(labels)


def _canonical_label(label):
    """Per label, because IDNA judges labels and an ASCII label is not IDNA's to judge: `a_b` (an SRV or DKIM
    owner name) is a DNS name IDNA 2008 refuses, so ASCII labels are only lowercased. An xn-- label is decoded
    and JUDGED EXACTLY AS its Unicode spelling would be — one name, one verdict, whichever spelling arrives."""
    if label.isascii():
        low = label.lower()
        if not low.startswith("xn--") or idna is None:
            return low
        try:
            candidate = low[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return low   # not punycode at all: an ASCII label like any other, kept as it is
        if candidate.isascii():
            return low   # xn--a is NOT the name a: an xn-- label whose decode is ASCII is no IDN, kept as it is
        try:
            judged = _judge_label(candidate)
        except ValueError:
            judged = None
        if judged is None or _alabel_label(judged) != low:
            # the punycode of a NON-canonical string (a ligature ﬁ, which UTS 46 maps to 'fi'; mü<SOFT HYPHEN>nchen, whose
            # ignorable the mapping deletes) or of something IDNA refuses: xn--jm6c is not the name fi and no registry
            # issues such an A-label, but it IS a DNS label on the wire — kept as the opaque ASCII label it is, its own
            # name, never answered as the mapped one (which described another domain) and never voided
            return low
        return judged
    if idna is None:   # the stdlib codec is IDNA 2003 (faß.de -> fass.de, another registered name): refuse rather than mis-answer
        raise ValueError("the idna package is not installed: a non-ASCII name cannot be encoded faithfully")
    return _judge_label(label)


def _judge_label(ulabel):
    """The one ruling for a Unicode label: its U-label when IDNA 2008 (after UTS 46 mapping) accepts it; the
    A-label the wire carries when the ONLY objection is a disallowed codepoint (an emoji: xn--ls8h.la exists)
    and every other rule still holds; otherwise not a name."""
    try:
        return idna.decode(idna.encode(ulabel, uts46=True).decode("ascii"))
    except idna.InvalidCodepoint as exc:
        alabel = _wire_alabel(ulabel)
        if alabel is None:
            raise ValueError(f"not an IDNA 2008 name: {exc}") from None
        return alabel
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValueError(f"not an IDNA 2008 name: {exc}") from None


def _wire_alabel(label):
    """UTS 46 mapping then plain punycode, for a label IDNA 2008 refuses only because a codepoint is DISALLOWED.
    idna stops at the first disallowed codepoint, so the rules it never reached are applied here by hand, with
    its own checkers: the joiners' and middle dot's context, no leading combining mark, the hyphen rule, bidi
    (RFC 5893 — a Hebrew letter next to a Latin one is not a label, emoji or not), and 63 octets encoded. A
    mapping that yields a character the filter refuses (U+00A8 maps to a space plus a combining mark) is none."""
    from idna import core as _core
    try:
        mapped = idna.uts46_remap(label)
        if not mapped or mapped.isascii() or not all(c != "." and _hostname_char(c) for c in mapped):
            return None
        _core.check_nfc(mapped); _core.check_hyphen_ok(mapped); _core.check_initial_combiner(mapped)
        for pos, c in enumerate(mapped):
            cp = ord(c)
            if _core.intranges_contain(cp, _core.idnadata.codepoint_classes["CONTEXTJ"]) and not _core.valid_contextj(mapped, pos):
                return None
            if _core.intranges_contain(cp, _core.idnadata.codepoint_classes["CONTEXTO"]) and not _core.valid_contexto(mapped, pos):
                return None
        _core.check_bidi(mapped)
        alabel = "xn--" + mapped.encode("punycode").decode("ascii")
        return alabel if len(alabel) <= 63 else None
    except (idna.IDNAError, UnicodeError):
        return None



# The codepoints IDNA 2008 admits only in context (RFC 5892 appendix A): the joiners ZWNJ/ZWJ (CONTEXTJ — a Persian
# نامه‌ای or a Devanagari conjunct) and the five CONTEXTO marks (Catalan col·legi.cat, Greek keraia, Hebrew geresh/
# gershayim, the katakana middle dot). Category Cf/Po, so neither alnum nor a mark; the idna package rules on context.
_IDNA_CONTEXT = "\u200c\u200d\u00b7\u0375\u05f3\u05f4\u30fb"


def _alabel(name):
    """The A-label (punycode) RDAP and WHOIS are asked about. IDNA 2008 via the idna package: the stdlib codec
    is IDNA 2003 and maps ZWNJ/ZWJ to NOTHING, so python-whois's own domain.encode('idna') turned نامه‌ای.com
    into xn--mgba3gch31f.com — a DIFFERENT registered name (نامهای.com) — and its registrar and dates were
    cached under the caller's spelling. Raises ValueError for a name IDNA refuses (a joiner out of context)."""
    return ".".join(_alabel_label(label) for label in name.split("."))


def _alabel_label(label):
    if label.isascii():   # an ASCII label (a_b included) is passed as it is, lowercased; IDNA is not asked
        return label.lower()
    if idna is None:   # canonical_hostname already refused every non-ASCII name on this path
        raise ValueError("the idna package is not installed: a non-ASCII name cannot be encoded faithfully")
    try:
        return idna.encode(label, uts46=True).decode("ascii")   # UTS 46 maps case and width first: plain IDNA 2008 refuses an uppercase Ü outright (Bücher.example); the joiners survive (non-transitional)
    except idna.InvalidCodepoint as exc:
        alabel = _wire_alabel(label)
        if alabel is None:
            raise ValueError(f"not an IDNA 2008 name: {exc}") from None
        return alabel
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValueError(f"not an IDNA 2008 name: {exc}") from None


def _env_int(name, default):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"whois_rdap: {name}={raw!r} is not a number: using {default}", file=sys.stderr)
        return default


def rdap_lookup(domain, timeout):
    url = f"https://rdap.org/domain/{urllib.parse.quote(_alabel(domain), safe='')}"   # RFC 7482: the A-label; a U-label with a joiner is a different question
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    data = json.loads(body)
    return url, data


def rdap_created_at(rdap_data):
    for event in rdap_data.get("events", []):
        action = str(event.get("eventAction", "")).strip().lower()
        if action in {"registration", "registered", "created"}:
            event_date = event.get("eventDate")
            if not event_date:
                continue
            parsed = parse_iso_datetime(str(event_date))
            if parsed is not None:
                return parsed
    return None


def rdap_events(rdap_data):
    events = []
    for event in rdap_data.get("events", []):
        action = str(event.get("eventAction", "")).strip()
        date_value = event.get("eventDate")
        parsed = parse_iso_datetime(str(date_value)) if date_value else None
        events.append(
            {
                "action": action,
                "date": parsed.isoformat() if parsed else str(date_value) if date_value else None,
            }
        )
    return events


def rdap_nameservers(rdap_data):
    results = []
    for ns in rdap_data.get("nameservers", []):
        name = ns.get("ldhName") or ns.get("unicodeName")
        if name:
            results.append(name)
    return results


def rdap_registrar_info(rdap_data):
    for entity in rdap_data.get("entities", []):
        roles = [str(role).lower() for role in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        registrar_name = None
        registrar_country = None
        if isinstance(vcard, list) and len(vcard) == 2:
            for entry in vcard[1]:
                if not isinstance(entry, list) or len(entry) < 4:
                    continue
                key = entry[0]
                value = entry[3]
                if key == "fn" and isinstance(value, str):
                    registrar_name = value
                if key == "adr" and isinstance(value, list) and len(value) >= 7:
                    country = value[6]
                    if isinstance(country, str) and country.strip():
                        registrar_country = country.strip()
        return registrar_name, registrar_country
    return None, None


def _iso(value):
    """A python-whois date field as ISO text, or None: the field may be missing, a datetime, a list of them, or the RAW
    string python-whois could not parse ('0000-00-00', 'not defined') — normalize_datetime answers None for those, and
    calling .isoformat() on that None dropped every WHOIS field of the entry and its cache payload, for good."""
    parsed = normalize_datetime(value) if value else None
    return parsed.isoformat() if parsed else None


def whois_lookup(domain):
    alabel = _alabel(domain)
    if alabel == domain:
        res = whois.whois(domain)
    else:
        # Asked about the A-label, read as the U-label. whois.whois() can do neither: it encodes with
        # the IDNA 2003 codec, which drops the joiners, and it cuts an A-label down to its public
        # suffix (its list has U-labels only: xn--fsqu00a.xn--55qx5d.cn became xn--55qx5d.cn) and
        # finds the parsers for .рф and .中国 by U-label.
        text = whois.NICClient().whois_lookup(None, alabel.encode("ascii"), 0)
        res = whois.WhoisEntry.load(domain, text)
    created = normalize_datetime(res.creation_date)
    registrant_org = getattr(res, "org", None)
    registrant_address_parts = []
    for key in ("address", "city", "state", "zipcode", "country"):
        value = getattr(res, key, None)
        if not value:
            continue
        if isinstance(value, (list, tuple)):
            registrant_address_parts.extend([str(v) for v in value if v])
        else:
            registrant_address_parts.append(str(value))
    registrant_address = ", ".join(dict.fromkeys(registrant_address_parts)) if registrant_address_parts else None
    return {
        "created_at": created.isoformat() if created else None,
        "expiration_date": _iso(res.expiration_date),   # the PARSED value is guarded: '0000-00-00'/'unknown' survive python-whois as strings and used to drop every field
        "updated_date": _iso(res.updated_date),
        "registrar": res.registrar,
        "name_servers": list(res.name_servers) if res.name_servers else None,
        "registrant_org": registrant_org,
        "registrant_address": registrant_address,
    }, created


def root_domain(domain):
    domain = domain.strip().strip(".")
    if not domain:
        return ""
    private_suffix, _, _, _ = private_suffix_info(domain)
    if private_suffix:
        return private_suffix
    psl = _get_psl()
    sld = psl.privatesuffix(domain)
    return sld or domain


def load_cache(path):
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_SH)   # save_cache's in-place fallback holds LOCK_EX across its truncate: a reader waits it out (where the filesystem locks at all: both sides fall back to unlocked I/O on one that does not, and there a mid-write read can still see a truncated file)
            except ImportError:   # no fcntl on this platform (Windows, where the binary and this helper also run): unlocked, as before the lock existed
                pass
            except OSError as exc:   # a filesystem without flock (some NFS/FUSE mounts): read unlocked rather than read {} and save one entry over the cache
                print(f"warning: whois cache {path} cannot be locked ({exc}); reading it unlocked", file=sys.stderr)
            return json.load(handle)   # instead of seeing a truncated file, returning {} and saving ONE entry over the whole cache
    except (OSError, ValueError):
        return {}


def save_cache(path, data):
    if not path:
        return
    path = os.path.realpath(path)   # write THROUGH a symlinked cache path, as the old open(path, "w") did: the atomic rename replaces the TARGET, not the link
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    # write-then-rename: up to DNSGEEO_WHOIS_WORKERS x the API's thread pool of these helpers share one
    # cache file, and an in-place truncate+write under another writer left a sparse, unparseable file
    # that load_cache then discarded forever
    try:
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=d)
    except PermissionError:
        # the DIRECTORY refuses a temp file (a root-owned /var/cache with a cache the service user owns): the rename
        # cannot happen, but the file itself can still be rewritten in place — under a lock, so the concurrent
        # helpers that motivated the rename do not interleave, and load_cache takes the shared lock: a reader that
        # lands mid-write waits for the whole file instead of reading a truncated one and saving {} + one entry over it
        # (on a filesystem that refuses flock both sides go unlocked and that residual returns; a warning says so)
        if not os.path.isfile(path) or not os.access(path, os.W_OK):
            raise
        with open(os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)), "w", encoding="utf-8") as handle:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except ImportError:
                pass
            except OSError as exc:   # a filesystem without flock: write unlocked (as the old open(path, "w") did) rather than never save there
                print(f"warning: whois cache {path} cannot be locked ({exc}); rewriting it unlocked", file=sys.stderr)
            body = json.dumps(data)   # serialised BEFORE the truncate: a failing dump must not leave an empty cache
            handle.truncate(0)
            handle.write(body)
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        try:   # keep the PREVIOUS file's mode: a cache an operator made 0600 must not become 0644 on the first rewrite (mkstemp is 0600)
            mode = os.stat(path).st_mode & 0o777
        except OSError:   # a NEW file: what open(path, "w") would have given it — 0666 under the process umask, so a 0077 umask still yields 0600
            cur = os.umask(0)
            os.umask(cur)
            mode = 0o666 & ~cur
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def cache_entry_is_fresh(entry, ttl_hours):
    if not entry or ttl_hours <= 0:
        return False
    fetched_at = entry.get("fetched_at")
    if not fetched_at:
        return False
    parsed = parse_iso_datetime(fetched_at)
    if parsed is None:
        return False
    now = dt.datetime.now(dt.timezone.utc)
    return now - parsed <= dt.timedelta(hours=ttl_hours)


def refresh_refused(root, redis_client, cache_path):
    """Why `root` may not be looked up again now although an answer is saved, or "".

    Two limits, shared by every process on the same Redis (or cache file): one forced lookup
    per domain per DNSGEEO_WHOIS_REFRESH_INTERVAL_S, and DNSGEEO_WHOIS_REFRESH_PER_MINUTE
    over all domains. A limit that cannot be checked refuses. The reason goes to the caller,
    so it never names the server's own hosts or paths."""
    try:
        interval = int(os.getenv("DNSGEEO_WHOIS_REFRESH_INTERVAL_S") or 60)
        per_minute = int(os.getenv("DNSGEEO_WHOIS_REFRESH_PER_MINUTE") or 10)
        too_soon = f"refresh limit: one forced lookup of a domain every {interval} s"
        too_many = f"refresh limit: {per_minute} forced lookups a minute"
        now = time.time()
        if redis_client is not None:
            mark = f"dnsgeeo:whois:refresh:{root}"
            if interval > 0 and not redis_client.set(mark, "1", nx=True, ex=interval):
                return too_soon
            total = f"dnsgeeo:whois:refreshes:{int(now // 60)}"
            count = redis_client.incr(total)
            redis_client.expire(total, 120)
            if count > per_minute:
                redis_client.delete(mark)
                return too_many
            return ""
        import fcntl
        with open(cache_path + ".refreshes", "a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.seek(0)
            recent = [(d, t) for d, t in json.loads(handle.read() or "[]")
                      if now - t < max(interval, 60)]
            if any(d == root and now - t < interval for d, t in recent):
                return too_soon
            if sum(now - t < 60 for _, t in recent) >= per_minute:
                return too_many
            handle.seek(0)
            handle.truncate()
            json.dump(recent + [(root, now)], handle)
        return ""
    except Exception:
        return "refresh limit could not be checked"


def main():
    args = parse_args()
    started = time.monotonic()
    refresh = os.getenv("DNSGEEO_WHOIS_REFRESH") == "1"
    if args.psl_private_list:
        _, owners = load_psl_private_rules()
        entries = []
        for suffix, owner in sorted(owners.items()):
            entries.append({"suffix": suffix, "owner": owner})
        if args.pretty:
            print(json.dumps(entries, indent=2, sort_keys=False))
        else:
            print(json.dumps(entries))
        return 0

    inputs = []
    if args.list:
        inputs.extend([v.strip() for v in args.list.split(",") if v.strip()])
    inputs.extend(args.domains)

    if not inputs:
        print("No domains provided", file=sys.stderr)
        return 2

    env_cache_path = os.getenv("DNSGEEO_WHOIS_CACHE_PATH")
    cache_path = args.cache_path or env_cache_path or os.path.expanduser(
        "~/.cache/dnsgeeo-whois-cache.json"
    )

    env_ttl = os.getenv("DNSGEEO_WHOIS_CACHE_TTL_HOURS")
    ttl_hours = args.cache_ttl_hours
    if ttl_hours is None:
        ttl_hours = _env_int("DNSGEEO_WHOIS_CACHE_TTL_HOURS", 24)   # a typo here failed EVERY request while /health stayed green

    redis_url = os.getenv("DNSGEEO_WHOIS_REDIS_URL", "")
    redis_client = None
    if redis_url:
        try:
            import redis  # type: ignore
        except ImportError as exc:
            print("error: redis module not installed", file=sys.stderr)
            return 2
        # A stalled Redis must not use up the time a refresh has to give the saved answer in.
        wait = max(0.1, min(2.0, args.timeout / 4)) if refresh else None
        try:
            redis_client = redis.Redis.from_url(
                redis_url, **({"socket_timeout": wait, "socket_connect_timeout": wait} if refresh else {}))
        except ValueError:   # its text quotes the part it could not read, which may be the password
            print("error: DNSGEEO_WHOIS_REDIS_URL is not a valid redis URL (a password's special characters "
                  "must be percent-encoded)", file=sys.stderr)
            return 2

    cache = {} if args.no_cache else load_cache(cache_path)
    cache_dirty = False

    roots = []
    domain_to_root = {}
    invalid = set()
    canonical = {}   # caller's spelling -> the one form classified, cached and looked up (the answer keeps the spelling)
    for domain in inputs:
        name = domain.strip().removesuffix(".")   # the root's dot, once: any other outer dot is an empty label
        if not valid_hostname(name):
            invalid.add(domain)   # answered by name below; never looked up, never a cache key
            domain_to_root[domain] = ""
            continue
        canonical[domain] = canonical_hostname(name)
        root = root_domain(canonical[domain])
        domain_to_root[domain] = root
        if root and root not in roots:
            roots.append(root)

    root_results = {}

    def _lookup_root(root):
        """Per-root RDAP+WHOIS lookup. Designed to be run from a thread pool —
        the only shared state read is `cache` (read-only dict snapshot taken
        before workers start) and `redis_client` (thread-safe). Returns a
        tuple of (root, entry, cache_hit, cache_payload_or_None) so the
        main thread can apply cache updates serially after fan-in."""
        cached = None
        if redis_client is not None:
            try:
                cached_raw = redis_client.get(f"dnsgeeo:whois:{root}")
                if cached_raw:
                    cached = json.loads(cached_raw)
            except Exception:
                cached = None

        if cached is None and cache:
            cached = cache.get(root)

        fresh = bool(cached) and cache_entry_is_fresh(cached, ttl_hours)
        if fresh or (cached and refresh):
            saved = dict(cached.get("data", {}), whois_fetched_at=cached.get("fetched_at"))
            if not refresh:
                return root, saved, True, None
            return _refresh_root(root, saved, fresh)
        return _refresh_root(root, None, False) if refresh else _query_root(root)

    def _refresh_root(root, saved, fresh):
        """Look `root` up although an answer is saved. When that is refused, fails or takes
        too long, the answer is the saved one, dated, with the reason beside it. A root with
        nothing `saved` keeps the same time, or it would cost the others theirs."""
        # The caller kills this process at --timeout, and the saved answer would be lost with it.
        deadline = started + max(args.timeout * 0.75, args.timeout - 3)
        why = "no answer in time" if time.monotonic() >= deadline else ""
        if not why:
            done = []

            def ask():
                try:
                    no = refresh_refused(root, redis_client, cache_path) if fresh else ""
                    if no:
                        done.append((root, {"whois_error": no}, False, None))
                    elif time.monotonic() < deadline:
                        done.append(_query_root(root, saved))
                except Exception:
                    # Not a registry's own answer (`_query_root` reports those): its text may
                    # name this server's hosts or paths, and this goes to the caller.
                    done.append((root, {"domain": root, "whois_error": "the lookup failed"}, False, None))

            thread = threading.Thread(target=ask, daemon=True)
            thread.start()
            thread.join(max(0.0, deadline - time.monotonic()))
            if done:
                entry = done[0][1]
                why = entry.get("whois_error") or entry.get("rdap_error") or ""
                if not why or saved is None:
                    return done[0]
            else:
                why = "no answer in time"
        if saved is None:
            return root, {"domain": root, "whois_error": why}, False, None
        saved["whois_refresh_error"] = " ".join(why.split())[:300]
        return root, saved, True, None

    def _query_root(root, saved=None):
        entry = {"domain": root}
        created = None
        created_source = None
        registrar = None
        registrar_country = None
        name_servers = None

        if not args.no_rdap:
            try:
                url, data = rdap_lookup(root, args.timeout)
                entry["rdap_url"] = url
                entry["rdap_status"] = data.get("status")
                entry["rdap_events"] = rdap_events(data)
                rdap_ns = rdap_nameservers(data)
                if rdap_ns:
                    name_servers = rdap_ns
                rdap_created = rdap_created_at(data)
                if rdap_created:
                    entry["rdap_created_at"] = rdap_created.isoformat()
                    created = rdap_created
                    created_source = "rdap"
                r_name, r_country = rdap_registrar_info(data)
                registrar = r_name or registrar
                registrar_country = r_country or registrar_country
            except (urllib.error.URLError, ValueError) as exc:
                entry["rdap_error"] = str(exc)

        if not args.no_whois:
            try:
                whois_info, whois_created = whois_lookup(root)
                entry.update(
                    {
                        "whois_created_at": whois_info.get("created_at"),
                        "whois_expiration_date": whois_info.get("expiration_date"),
                        "whois_updated_date": whois_info.get("updated_date"),
                        "registrant_org": whois_info.get("registrant_org"),
                        "registrant_address": whois_info.get("registrant_address"),
                    }
                )
                registrar = whois_info.get("registrar") or registrar
                whois_ns = whois_info.get("name_servers")
                if whois_ns:
                    name_servers = whois_ns
                if created is None and whois_created is not None:
                    created = whois_created
                    created_source = "whois"
            except Exception as exc:  # python-whois can raise varied exceptions
                entry["whois_error"] = str(exc)

        if registrar:
            entry["registrar"] = registrar
        if registrar_country:
            entry["registrar_country"] = registrar_country
        if name_servers:
            entry["name_servers"] = name_servers
            entry["is_afraid_hosted"] = any(
                ns.lower().endswith(".afraid.org") for ns in name_servers if isinstance(ns, str)
            )
            if entry["is_afraid_hosted"]:
                entry["is_afraid_public_reg"] = is_afraid_public_registration(root)

        if created is not None:
            created_utc = created.astimezone(dt.timezone.utc)
            entry["created_at"] = created_utc.isoformat()
            entry["created_at_source"] = created_source
            now_utc = dt.datetime.now(dt.timezone.utc)
            if now_utc >= created_utc:
                age_days = int((now_utc - created_utc).total_seconds() / 86400)
                entry["age_days"] = age_days

        if saved and saved.get("created_at") and created is None and not entry.get("whois_error"):
            entry["whois_error"] = "the answer had no registration data"
        fetched_at = dt.datetime.now(dt.timezone.utc).isoformat()
        if "rdap_url" in entry or "whois_created_at" in entry:
            entry["whois_fetched_at"] = fetched_at

        cache_payload = None
        if not args.no_cache and root:
            if not entry.get("whois_error") and not entry.get("rdap_error"):
                cache_payload = {
                    "fetched_at": fetched_at,
                    "data": entry,
                }
                if redis_client is not None:
                    # Redis client is thread-safe — issue the SET from the
                    # worker so concurrent workers fan out their writes too.
                    try:
                        redis_client.setex(
                            f"dnsgeeo:whois:{root}",
                            int(ttl_hours * 3600),
                            json.dumps(cache_payload),
                        )
                    except Exception:
                        pass
        return root, entry, False, cache_payload

    # Run per-root lookups in parallel. Each root needs RDAP (HTTP) + WHOIS
    # (TCP/43) round-trips — both are network-bound, so threads suit the
    # workload and avoid forking N python interpreters. Workers default to
    # 8 (covers the common malware-analysis case of 1-10 distinct roots
    # per task end-to-end in ~the slowest single-domain time).
    workers = max(1, min(args.workers, len(roots) or 1))
    if workers == 1 or not roots:
        # Sequential path — preserve old behaviour for --workers 1 / debug.
        for root in roots:
            r, entry, cache_hit, payload = _lookup_root(root)
            root_results[r] = (entry, cache_hit)
            if payload is not None:
                cache[r] = payload
                cache_dirty = True
    else:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(_lookup_root, root) for root in roots]
            for fut in as_completed(futures):
                try:
                    r, entry, cache_hit, payload = fut.result()
                except Exception as exc:
                    print(f"whois_rdap: worker error: {exc}", file=sys.stderr)
                    continue
                root_results[r] = (entry, cache_hit)
                if payload is not None:
                    cache[r] = payload
                    cache_dirty = True

    results = []
    for domain in inputs:
        if domain in invalid:
            results.append({"domain": domain, "error": "invalid hostname", "whois_error": "invalid hostname"})   # whois_error is the field the Go wrapper forwards (whois_tool.go); "error" alone vanished in the CLI/API output
            continue
        root = domain_to_root.get(domain, "")
        root_entry, cache_hit = root_results.get(root, ({"domain": root}, False))
        entry = copy.deepcopy(root_entry)
        entry["domain"] = domain
        public_sld, private_sld, private_suffix, private_owner, is_private, private_supported = psl_private_info(canonical[domain])
        if private_supported:
            if public_sld:
                entry["psl_public_registrable_domain"] = public_sld
                public_suffix = registrable_suffix(public_sld)
                if public_suffix:
                    entry["psl_public_suffix"] = public_suffix
            if private_sld:
                entry["psl_registrable_domain"] = private_sld
            if private_suffix:
                entry["psl_private_suffix"] = private_suffix
                if private_owner:
                    entry["psl_private_owner"] = private_owner
            entry["psl_is_private"] = is_private
        suffix_provider = ddns_provider_by_suffix(canonical[domain])
        if suffix_provider:
            entry["ddns_provider_by_suffix"] = suffix_provider
        ns_providers = ddns_providers_by_ns(entry.get("name_servers"))
        if ns_providers:
            entry["ddns_providers_by_ns"] = ns_providers
        combined = sorted(set([p for p in [suffix_provider] if p] + ns_providers))
        if combined:
            entry["ddns_providers"] = combined
        if root:
            entry["root_domain"] = root
        if cache_hit:
            entry["cache_hit"] = True
        results.append(entry)

    if cache_dirty and not args.no_cache:
        try:
            save_cache(cache_path, cache)
        except OSError as exc:   # the cache is an optimisation: a store that refuses it must not cost the caller the results just collected
            print(f"warning: whois cache not saved to {cache_path}: {exc}", file=sys.stderr)

    if args.pretty:
        print(json.dumps(results, indent=2, sort_keys=False))
    else:
        print(json.dumps(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
