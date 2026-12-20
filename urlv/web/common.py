"""Constantes y utilidades compartidas por los checks de URL."""

import contextlib
import io
import sys
import threading
import time
import warnings
from urllib.parse import urlsplit

import tldextract
from rich.console import Console

warnings.filterwarnings("ignore", category=UserWarning)
console = Console()
TEXT_CACHE_FILES = {
    "openphish_feed": "openphish_feed.txt",
    "stevenblack_hosts": "stevenblack_hosts.txt",
    "rdap_bootstrap": "rdap_dns.json",
}
HTTP_TIMEOUT = (5, 10)
# Phishing kits often serve a decoy to obvious scanners, so look like a browser.
HTTP_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)
MAX_BODY_BYTES = 2_000_000
FETCH_DEADLINE_SECONDS = 30
MAX_REDIRECTS = 10
FEED_TIMEOUT = (5, 15)
STEVENBLACK_HOSTS_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
SPAMHAUS_DBL_ZONE = "dbl.spamhaus.org"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"
CENSYS_HOST_URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"
NETLAS_HOST_URL = "https://app.netlas.io/api/host/{host}/"
ENABLED_VALUES = {"1", "true", "TRUE", "yes", "YES"}


# Usa la lista de sufijos incluida en tldextract: no descarga nada en cada ejecución.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def _registrable_domain(hostname):
    extracted = _TLD_EXTRACT(hostname.lower().strip("."))
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return hostname.lower().strip(".")


def _hostname_candidates(hostname):
    host = hostname.lower().strip(".")
    candidates = [host]
    registrable = _registrable_domain(host)
    if registrable and registrable not in candidates:
        candidates.append(registrable)
    return candidates


def _parse_hosts_domains(text):
    domains = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        for host in parts[1:]:
            normalized = host.lower().strip(".")
            if normalized and normalized not in {"localhost", "localhost.localdomain", "local", "broadcasthost"}:
                domains.add(normalized)
    return domains


def _escape_urlscan_query_value(value):
    escaped = []
    for char in value:
        if char in r'+-=&&||><!(){}[]^"~*?:\/':
            escaped.append(f"\\{char}")
        else:
            escaped.append(char)
    return "".join(escaped)


def _summarize_urlscan_result(item):
    task = item.get("task", {})
    page = item.get("page", {})
    verdicts = item.get("verdicts", {})
    return {
        "id": item.get("_id"),
        "url": task.get("url"),
        "time": task.get("time"),
        "result": task.get("reportURL") or item.get("result"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "verdicts": {
            "urlscan": verdicts.get("urlscan", {}),
            "engines": verdicts.get("engines", {}),
            "community": verdicts.get("community", {}),
        },
        "score": item.get("score"),
    }


def _summarize_censys_service(service):
    return {
        "port": service.get("port"),
        "protocol": service.get("protocol"),
        "transport_protocol": service.get("transport_protocol"),
        "scan_time": service.get("scan_time"),
        "service_name": service.get("service_name"),
    }


def _summarize_netlas_port(port):
    return {
        "port": port.get("port"),
        "protocol": port.get("protocol"),
        "transport_protocol": port.get("prot4"),
        "application_protocol": port.get("prot7"),
    }


class _ThreadScopedStream:
    """Stream proxy that captures writes from one thread and passes the rest through."""

    def __init__(self, original, owner, buffer):
        self._original = original
        self._owner = owner
        self._buffer = buffer

    def write(self, data):
        if threading.get_ident() == self._owner:
            return self._buffer.write(data)
        return self._original.write(data)

    def flush(self):
        self._original.flush()

    def __getattr__(self, name):
        return getattr(self._original, name)


@contextlib.contextmanager
def _capture_thread_output():
    """Capture stdout/stderr of the calling thread only.

    contextlib.redirect_stdout swaps sys.stdout for the whole process, which
    swallowed the output of the other checks running in parallel.
    """
    out, err = io.StringIO(), io.StringIO()
    owner = threading.get_ident()
    original_out, original_err = sys.stdout, sys.stderr
    sys.stdout = _ThreadScopedStream(original_out, owner, out)
    sys.stderr = _ThreadScopedStream(original_err, owner, err)
    try:
        yield out, err
    finally:
        sys.stdout, sys.stderr = original_out, original_err


def _read_limited_body(response, max_bytes=MAX_BODY_BYTES, deadline_seconds=FETCH_DEADLINE_SECONDS):
    """Read at most max_bytes of a streamed response within an overall deadline.

    Returns (body, truncated). read1() returns after a single socket read, so a
    server that drips bytes cannot hold the analysis open past the deadline
    (plus one read timeout).
    """
    deadline = time.monotonic() + deadline_seconds
    chunks = []
    size = 0
    truncated = False
    raw = response.raw
    read1 = getattr(raw, "read1", None)
    try:
        while True:
            if read1 is not None:
                chunk = read1(65536, decode_content=True)
            else:
                chunk = raw.read(8192, decode_content=True)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes or time.monotonic() > deadline:
                truncated = True
                break
    finally:
        response.close()
    return b"".join(chunks)[:max_bytes], truncated


def _first_text(value):
    """WHOIS fields are sometimes lists; keep the first value as text."""
    if isinstance(value, (list, tuple)):
        value = next((item for item in value if item), None)
    return str(value) if value is not None else None


def _cookie_flags(set_cookie_headers):
    """Evaluate cookie attributes from individual Set-Cookie headers.

    Attributes are parsed, not substring-matched, so a cookie *value* that
    contains "secure" does not count. Secure and SameSite must be on every
    cookie; HttpOnly on at least one, since script-readable cookies (CSRF
    tokens, preferences) are legitimate.
    """
    per_cookie = []
    for header in set_cookie_headers:
        attributes = {
            part.split("=", 1)[0].strip().lower()
            for part in header.split(";")[1:]
        }
        per_cookie.append(attributes)
    if not per_cookie:
        return {"httponly": False, "secure": False, "samesite": False}
    return {
        "httponly": any("httponly" in attrs for attrs in per_cookie),
        "secure": all("secure" in attrs for attrs in per_cookie),
        "samesite": all("samesite" in attrs for attrs in per_cookie),
    }


def _set_cookie_headers(response):
    """Individual Set-Cookie headers; requests folds them into one string."""
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    getlist = getattr(raw_headers, "getlist", None)
    if callable(getlist):
        values = getlist("Set-Cookie")
        if values:
            return list(values)
    folded = {k.lower(): v for k, v in response.headers.items()}.get("set-cookie")
    return [folded] if folded else []


def _host_from_url(url):
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_FALLBACK_URL = "https://rdap.org/domain/{domain}"
RDAP_BOOTSTRAP_TTL = 7 * 24 * 60 * 60

# TLDs with the highest phishing/malware abuse rates in recent Spamhaus and
# Interisle reports (the old Freenom ones stay: their domains still circulate).
ABUSED_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "cfd", "sbs",
    "bond", "click", "rest", "cyou", "zip", "mov", "lol", "quest", "monster",
    "work", "country", "loan", "win", "bid", "date", "review", "racing",
    "download", "stream", "party", "science", "accountant", "cricket", "faith",
})

# Words phishing kits put in the registrable name itself ("secure-login.com").
PHISHING_NAME_WORDS = frozenset({
    "login", "signin", "logon", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "banking", "wallet", "webscr", "unlock",
    "recover", "suspended", "billing", "auth",
})

# Brands most impersonated in phishing (global and Spain). A brand token in the
# host whose registrable name is something else is a classic lure.
IMPERSONATED_BRANDS = frozenset({
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google",
    "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp",
    "linkedin", "dhl", "fedex", "usps", "docusign", "dropbox", "adobe",
    "coinbase", "binance", "metamask", "santander", "bbva",
    "caixabank", "bankinter", "sabadell", "unicaja", "kutxabank", "openbank",
    "correos", "seur", "agenciatributaria", "endesa", "iberdrola",
    "movistar", "vodafone", "bizum",
})

# Social-engineering phrases (English and Spanish). Generic words such as
# "click here" or "prize" are left out: they are common on legitimate pages.
SUSPICIOUS_CONTENT_PATTERNS = (
    r"urgent act now",
    r"free money",
    r"verify your (account|identity)",
    r"confirm your (account|identity|password)",
    r"your account (has been|was|will be) (suspended|locked|disabled|closed)",
    r"unusual (sign-?in )?activity",
    r"update your (payment|billing) (details|information|method)",
    r"you('ve| have) won",
    r"verifi(que|ca) (su|tu) cuenta",
    r"confirm(e|a) (su|tu) identidad",
    r"(su|tu) cuenta (ha sido|será|sera|est[aá]) (suspendida|bloqueada|cancelada)",
    r"actividad (inusual|sospechosa)",
    r"actualic?(e|a) (sus|tus) datos (bancarios|de pago)",
    r"(has|usted ha) ganado",
    r"paquete (retenido|pendiente de entrega)",
)
