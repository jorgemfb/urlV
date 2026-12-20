"""Checks locales del sitio: SSL, WHOIS, redirecciones, cabeceras, contenido y DNS."""


import ipaddress
import json
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from urllib.parse import urljoin, urlparse

import requests
import whois
from bs4 import BeautifulSoup
from dateutil import parser as dateparser

from urlv.web.common import (
    _TLD_EXTRACT,
    ABUSED_TLDS,
    HTTP_TIMEOUT,
    IMPERSONATED_BRANDS,
    PHISHING_NAME_WORDS,
    RDAP_BOOTSTRAP_TTL,
    RDAP_BOOTSTRAP_URL,
    RDAP_FALLBACK_URL,
    SUSPICIOUS_CONTENT_PATTERNS,
    _capture_thread_output,
    _cookie_flags,
    _first_text,
    _registrable_domain,
    _set_cookie_headers,
)


def _to_datetime(value):
    """Turn a WHOIS/RDAP date (datetime, date or text) into a datetime."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if isinstance(value, str) and value.strip():
        try:
            return dateparser.parse(value)
        except (ValueError, OverflowError):
            return None
    return None


def _earliest_date(value):
    """Registries often return several dates; the creation date is the oldest."""
    values = value if isinstance(value, (list, tuple)) else [value]
    dates = [d for d in (_to_datetime(v) for v in values) if d]
    if not dates:
        return None
    # Mixed naive/aware values cannot be compared: drop tzinfo for the choice.
    return min(dates, key=lambda d: d.replace(tzinfo=None))


def _tokens(label):
    return [t for t in re.split(r"[.\-_]+", label.lower()) if t]


class SiteChecksMixin:
    def _rdap_creation_date(self):
        """Registration date from RDAP, for TLDs where WHOIS gives no date.

        Uses the IANA bootstrap (cached a week) to find the registry's RDAP
        server, with rdap.org as a fallback. Returns a datetime or None.
        """
        if getattr(self, "offline", False):
            return None
        domain = _registrable_domain(self.domain)
        tld = domain.rsplit(".", 1)[-1]
        base = None
        try:
            raw = self._read_text_cache("rdap_bootstrap", RDAP_BOOTSTRAP_TTL)
            if raw is None:
                r = requests.get(RDAP_BOOTSTRAP_URL, timeout=HTTP_TIMEOUT)
                r.raise_for_status()
                raw = r.text
                self._write_text_cache("rdap_bootstrap", raw)
            for tlds, urls in json.loads(raw).get("services", []):
                if tld in tlds and urls:
                    base = next((u for u in urls if u.startswith("https://")), urls[0])
                    break
        except Exception as e:
            self._log(f"⚠️ RDAP bootstrap: {e}")
        url = f"{base.rstrip('/')}/domain/{domain}" if base else RDAP_FALLBACK_URL.format(domain=domain)
        try:
            r = requests.get(url, timeout=HTTP_TIMEOUT, headers={"Accept": "application/rdap+json"})
            if r.status_code != 200:
                return None
            events = r.json().get("events") or []
        except Exception as e:
            self._log(f"⚠️ RDAP: {e}")
            return None
        dates = [e.get("eventDate") for e in events if e.get("eventAction") == "registration"]
        return _earliest_date(dates)

    def _check_ssl_certificate(self):
        self._log("🔒 Verificando SSL...")
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, self.tls_port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
            # notAfter is GMT; compare in UTC rather than local time.
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            info = {
                "has_ssl": True,
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "days_until_expiry": days,
                "is_valid": days > 0,
                "expires_soon": days < 30,
            }
            sc = 25
            if not info["is_valid"]:
                sc -= 15
            if info["expires_soon"]:
                sc -= 5
            self._set_result("ssl", info)
            status = "ok" if info["is_valid"] and not info["expires_soon"] else "warning"
            reason = "Certificado TLS válido" if status == "ok" else "Certificado expirado o próximo a expirar"
            self._add_score(max(sc, 0), 25, name="ssl", status=status, reason=reason)
            self._log(f"✅ SSL válido (expira en {days} días)")
        except ssl.SSLCertVerificationError as e:
            # The server does speak TLS, but with an expired, self-signed or
            # mismatched certificate: a finding about the site, not a tool error.
            reason = f"Certificado no válido: {e.verify_message or e}"
            self._set_result("ssl", {"has_ssl": False, "certificate_invalid": True, "is_valid": False, "error": reason})
            self._add_score(0, 25, name="ssl", status="danger", reason=reason)
        except Exception as e:
            self.log_error("_check_ssl_certificate", e)
            self._set_result("ssl", {"has_ssl": False, "error": str(e)})
            self._add_score(0, 25, name="ssl", status="error", reason=str(e))

    def _check_domain_info(self):
        self._log("🌐 WHOIS...")
        try:
            whois_error = None
            d = None
            with _capture_thread_output() as (whois_stdout, whois_stderr):
                try:
                    d = whois.whois(self.domain)
                except Exception as e:
                    whois_error = e
            whois_warning = (whois_stderr.getvalue() or whois_stdout.getvalue()).strip()
            creation = _earliest_date(getattr(d, "creation_date", None))
            exp = _earliest_date(getattr(d, "expiration_date", None))
            source = "whois"
            if creation is None:
                # Some registries (or a blocked port 43) give WHOIS no date:
                # RDAP over HTTPS often still has it.
                creation = self._rdap_creation_date()
                source = "rdap" if creation else None
                if creation is None and whois_error is not None and not whois_warning:
                    # No evidence about the age: report it as unknown below
                    # instead of scoring 0/20 for a connectivity failure.
                    whois_warning = f"WHOIS falló: {whois_error}"
            if creation and isinstance(creation, datetime) and creation.tzinfo:
                now = datetime.now(creation.tzinfo)
            else:
                now = datetime.now()
            age = (now - creation).days if creation else None
            info = {
                "domain": self.domain,
                "registrar": _first_text(getattr(d, "registrar", None)),
                "creation_date": str(creation),
                "expiration_date": str(exp),
                "domain_age_days": age,
                "country": _first_text(getattr(d, "country", None)),
                "age_source": source,
            }
            if whois_warning and source != "rdap":
                info["warning"] = whois_warning
            sc = 0
            if age is None:
                reason = whois_warning or "WHOIS no devolvió fecha de creación"
                info["age_status"] = "unknown"
                self._mark_skipped("domain_age", reason, report=True)
                self._set_result("domain", info)
                self._add_score(0, 0, name="domain_age", status="skipped", reason=reason)
                self._log("⚠️ WHOIS sin fecha de creación")
                return
            if age > 365:
                sc += 20
            elif age > 90:
                sc += 12
            elif age > 30:
                sc += 6
            self._set_result("domain", info)
            status = "ok" if sc >= 12 else "warning" if sc else "weak"
            self._add_score(sc, 20, name="domain_age", status=status, reason=f"Dominio con {age} días")
            self._log(f"✅ Dominio edad {age} días")
        except Exception as e:
            self.log_error("_check_domain_info", e)
            self._set_result("domain", {"error": str(e)})
            self._add_score(0, 20, name="domain_age", status="error", reason=str(e))

    def _check_redirections(self):
        self._log("🔄 Redirecciones...")
        try:
            r = self._fetch_url()
            chain = [
                {
                    "step": i + 1,
                    "from_url": h.url,
                    "to_url": h.headers.get("Location"),
                    "status_code": h.status_code,
                }
                for i, h in enumerate(r.history)
            ]
            for red in chain:
                self._log(f"   {red['from_url']} → {red['to_url']} ({red['status_code']})")
            self._set_result("redirections", {
                "total_redirects": len(r.history),
                "redirect_chain": chain,
                "final_url": r.url,
            })
            sc = 8
            original = urlparse(self.url)
            final = urlparse(r.url)
            degraded_https = original.scheme == "https" and final.scheme == "http"
            opaque_cross_domain = (
                original.hostname
                and final.hostname
                and _registrable_domain(original.hostname) != _registrable_domain(final.hostname)
            )
            if degraded_https or len(r.history) > 5:
                sc = 0
            elif len(r.history) > 2:
                sc = 5
            elif opaque_cross_domain and len(r.history) > 1:
                sc = 6
            reason = "Redirecciones normales"
            if degraded_https:
                reason = "Redirección degrada HTTPS a HTTP"
            elif len(r.history) > 5:
                reason = "Cadena de redirecciones excesiva"
            elif opaque_cross_domain and len(r.history) > 1:
                reason = "Redirección entre dominios distintos"
            status = "ok" if sc == 8 else "warning" if sc else "danger"
            self._add_score(sc, 8, name="redirections", status=status, reason=reason)
        except Exception as e:
            self.log_error("_check_redirections", e)
            self._set_result("redirections", {"error": str(e)})
            self._add_score(0, 8, name="redirections", status="error", reason=str(e))

    def _check_http_headers(self):
        self._log("🛡️ Headers...")
        try:
            r = self._fetch_url()
            headers = {k.lower(): v for k, v in r.headers.items()}
            csp = headers.get("content-security-policy")
            frame_protection = headers.get("x-frame-options") or (
                csp if csp and "frame-ancestors" in csp.lower() else None
            )
            sec = {
                h: headers.get(h)
                for h in [
                    "strict-transport-security",
                    "content-security-policy",
                    "x-frame-options",
                    "x-content-type-options",
                    "referrer-policy",
                    "permissions-policy",
                ]
            }
            sec["frame-protection"] = frame_protection
            cookies = _set_cookie_headers(r)
            flags = _cookie_flags(cookies)
            self._log(f"   Headers: {sec}")
            self._log(f"   Cookie flags: {flags}")
            header_weights = {
                "strict-transport-security": 3,
                "content-security-policy": 4,
                "frame-protection": 3,
                "x-content-type-options": 2,
                "referrer-policy": 2,
                "permissions-policy": 1,
            }
            sc = sum(weight for h, weight in header_weights.items() if sec.get(h))
            max_sc = 15
            cookie_score = 0
            cookie_max = 0
            if cookies:
                cookie_max = 5
                cookie_score = sum(1 for v in flags.values() if v)
                if flags.get("secure") and flags.get("httponly"):
                    cookie_score += 1
                if all(flags.values()):
                    cookie_score += 1
                cookie_score = min(cookie_score, cookie_max)
                sc += cookie_score
                max_sc += cookie_max
            self._set_result("headers", {
                "security_headers": sec,
                "cookie_flags": flags,
                "cookies_present": bool(cookies),
                "cookies_count": len(cookies),
                "cookie_score": cookie_score,
                "cookie_max": cookie_max,
            })
            status = "ok" if sc >= max_sc * 0.75 else "warning" if sc else "weak"
            self._add_score(sc, max_sc, name="headers", status=status, reason=f"{sc}/{max_sc} controles HTTP aplicables")
        except Exception as e:
            self.log_error("_check_http_headers", e)
            self._set_result("headers", {"error": str(e)})
            self._add_score(0, 15, name="headers", status="error", reason=str(e))

    def _check_content_analysis(self):
        self._log("📄 Contenido...")
        try:
            r = self._fetch_url()
            txt = r.text[:500000]
            soup = BeautifulSoup(txt, "html.parser")
            visible_text = soup.get_text(" ", strip=True)
            visible_lower = visible_text.lower()
            susp = [p for p in SUSPICIOUS_CONTENT_PATTERNS if re.search(p, visible_text, re.I)]
            trust = [
                w
                for w in ["privacy", "terms", "contact", "about", "support"]
                if w in visible_lower
            ]
            forms = soup.find_all("form")
            pw = [
                inp for inp in soup.find_all("input")
                if str(inp.get("type", "")).lower() == "password"
            ]
            credential_risks = self._credential_form_risks(soup, getattr(r, "url", None) or self.url)
            self._log(f"   Trust elems: {trust} | Suspicious: {susp} | Credenciales: {credential_risks}")
            self._set_result("content", {
                "trust_elements": trust,
                "suspicious_patterns": susp,
                "forms_count": len(forms),
                "password_inputs": len(pw),
                "credential_form_risks": credential_risks,
                "content_length": len(txt),
            })
            sc = 7 if not susp else 2
            sc += min(len(trust), 3)
            if pw and susp:
                sc -= 4
            else:
                sc -= len(susp) * 3
            sc = max(0, min(sc, 10))
            status = "ok" if not susp else "danger" if pw else "warning"
            reason = "Contenido cargado sin patrones sospechosos" if not susp else "Patrones sospechosos detectados"
            if credential_risks:
                sc = min(sc, 2)
                status = "danger"
                reason = "; ".join(credential_risks)
            self._add_score(sc, 10, name="content", status=status, reason=reason)
        except Exception as e:
            self.log_error("_check_content_analysis", e)
            self._set_result("content", {"error": str(e)})
            self._add_score(0, 10, name="content", status="error", reason=str(e))

    def _credential_form_risks(self, soup, page_url):
        """Password forms that post credentials somewhere they should not go."""
        risks = []
        page = urlparse(page_url)
        page_domain = _registrable_domain(page.hostname or "")
        # Relative actions resolve against <base href>, as the browser does.
        base_tag = soup.find("base", href=True)
        base_url = urljoin(page_url, str(base_tag["href"])) if base_tag else page_url
        for form in soup.find_all("form"):
            has_password = any(
                str(inp.get("type", "")).lower() == "password" for inp in form.find_all("input")
            )
            if not has_password:
                continue
            # The form action, plus any submit button that overrides it.
            targets = [form.get("action")] + [
                el.get("formaction") for el in form.find_all(["button", "input"]) if el.has_attr("formaction")
            ]
            for raw_action in targets:
                raw_action = str(raw_action or "")
                action = urlparse(urljoin(base_url, raw_action) if raw_action else page_url)
                if action.scheme == "http" or page.scheme == "http":
                    risk = "Formulario de contraseña sin HTTPS"
                elif action.hostname and _registrable_domain(action.hostname) != page_domain:
                    risk = f"Formulario de contraseña envía a otro dominio ({action.hostname})"
                else:
                    continue
                if risk not in risks:
                    risks.append(risk)
        return risks

    def _check_reputation_indicators(self):
        self._log("🎯 Reputación...")
        host = self.domain
        try:
            ipaddress.ip_address(host.strip("[]"))
            is_ip = True
        except ValueError:
            is_ip = False
        # Offline public suffix list: never fetch it from the network here.
        extracted = _TLD_EXTRACT(host)
        subdomain = "" if is_ip else extracted.subdomain
        name = "" if is_ip else extracted.domain
        suffix = "" if is_ip else extracted.suffix
        tld = suffix.rsplit(".", 1)[-1] if suffix else ""
        name_tokens = set(_tokens(name))
        host_tokens = set(_tokens(subdomain)) | name_tokens
        brands = sorted(b for b in IMPERSONATED_BRANDS if b in host_tokens and b not in name_tokens)
        # "paypal-secure.com": brand glued to a lure word in the registrable
        # name. A brand alone with other words ("google-analytics") is common.
        if len(name_tokens) > 1 and (PHISHING_NAME_WORDS & name_tokens or tld in ABUSED_TLDS):
            brands += sorted(b for b in IMPERSONATED_BRANDS & name_tokens if b not in brands)
        rep = {
            "length": len(host),
            "has_numbers": bool(re.search(r"\d", name or host)),
            "has_hyphen": "-" in host,
            "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
            "suspicious_tld": tld in ABUSED_TLDS,
            "is_ip": is_ip,
            # Unicode hostnames (Cyrillic "а" in pаypal) are the same IDN risk.
            "punycode": not host.isascii() or any(label.startswith("xn--") for label in host.split(".")),
            "phishing_words": sorted(PHISHING_NAME_WORDS & name_tokens),
            "brand_impersonation": brands,
        }
        self._log(f"   {rep}")
        sc = 10
        penalties = []
        if rep["is_ip"]:
            sc -= 6
            penalties.append("host es una IP")
        if rep["suspicious_tld"]:
            sc -= 6
            penalties.append(f"TLD de alto abuso (.{tld})")
        if rep["brand_impersonation"]:
            sc -= 6
            penalties.append(f"marca fuera de su dominio ({', '.join(rep['brand_impersonation'])})")
        if rep["punycode"]:
            sc -= 4
            penalties.append("dominio IDN/punycode (posible homógrafo)")
        if rep["phishing_words"]:
            sc -= 3
            penalties.append(f"palabras de phishing en el nombre ({', '.join(rep['phishing_words'])})")
        if rep["length"] > 45:
            sc -= 3
            penalties.append("dominio muy largo")
        if rep["subdomain_count"] > 3:
            sc -= 3
            penalties.append("muchos subdominios")
        if rep["has_numbers"] and rep["has_hyphen"]:
            sc -= 2
            penalties.append("números y guiones combinados")
        self._set_result("reputation", rep)
        sc = max(sc, 0)
        status = "ok" if sc >= 8 else "warning" if sc > 2 else "danger"
        reason = ", ".join(penalties) if penalties else "Sin señales reputacionales negativas fuertes"
        self._add_score(sc, 10, name="reputation", status=status, reason=reason)

    def _check_technical_indicators(self):
        self._log("⚙️ Técnicos...")
        tech = {}
        try:
            dkim_selectors = ["default", "mail", "google"]
            # DNSSEC is signed at the zone, and SPF/DMARC fall back to the
            # organizational domain, so a subdomain also checks its parent.
            zone = _registrable_domain(self.domain)
            parent = zone if zone != self.domain else None
            lookups = [("DNSKEY", parent), ("TXT", None), ("TXT", f"_dmarc.{self.domain}")]
            if parent:
                lookups += [("TXT", parent), ("TXT", f"_dmarc.{parent}")]
            lookups += [("TXT", f"{sel}._domainkey.{self.domain}") for sel in dkim_selectors]

            def prefetch(lookup):
                try:
                    self._resolve(*lookup)
                except Exception:
                    pass

            # Warm the DNS cache in parallel; the logic below then reads from it.
            with ThreadPoolExecutor(max_workers=len(lookups)) as pool:
                list(pool.map(prefetch, lookups))
            try:
                self._resolve("DNSKEY", parent)
                tech["dnssec"] = True
            except:
                tech["dnssec"] = False
            def txt_records(names, marker):
                for name in names:
                    try:
                        found = [str(r) for r in self._resolve("TXT", name) if marker in str(r).lower()]
                    except Exception:
                        found = []
                    if found:
                        return found
                return []

            tech["spf"] = txt_records([None] + ([parent] if parent else []), "v=spf")
            dkim = []
            for sel in dkim_selectors:
                try:
                    self._resolve("TXT", f"{sel}._domainkey.{self.domain}")
                    dkim.append(sel)
                except:
                    pass
            tech["dkim"] = dkim
            tech["dmarc"] = txt_records(
                [f"_dmarc.{self.domain}"] + ([f"_dmarc.{parent}"] if parent else []), "v=dmarc"
            )
            self._log(f"   {tech}")
            sc = 0
            if tech["dnssec"]:
                sc += 3
            if tech["spf"]:
                sc += 2
            if tech["dmarc"]:
                sc += 3
            self._set_result("technical", tech)
            max_sc = 3
            if tech["spf"] or tech["dmarc"]:
                max_sc += 5
            status = "ok" if max_sc and sc >= max_sc * 0.7 else "warning" if sc else "weak"
            self._add_score(sc, max_sc, name="technical", status=status, reason="DNSSEC y políticas de correo evaluadas; DKIM es informativo")
        except Exception as e:
            self.log_error("_check_technical_indicators", e)
            self._set_result("technical", {"error": str(e)})
            self._add_score(0, 3, name="technical", status="error", reason=str(e))
