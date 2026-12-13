"""Turn a MobSF static-analysis JSON report into app-indicator patterns.

MobSF (Mobile-Security-Framework-MobSF) lists, for an APK, its package name
and the domains, URLs and email addresses found in its code. Searching a RAM
image for those literals suggests whether the app was running or had been
used recently. Downloaded with, for example::

    curl -X POST --url http://127.0.0.1:8000/api/v1/report_json \
         --data "hash=<MD5 of the APK>" -H "Authorization: <MobSF API key>"

Check the API docs of your MobSF version (http://127.0.0.1:8000/api_docs),
because field names have changed between releases; this importer accepts
the common shapes and ignores anything it does not recognise.

Very common domains (schemas, standards bodies, Google infrastructure) are
dropped, because they occur in almost every app and would not point to one.

Query strings and fragments are removed from every URL, and only the host
is taken from Firebase findings. MobSF 4.6.5 reports ``firebase_urls`` as
findings (title, severity, description) whose description holds the URL,
and its Remote Config URL carries the app's Google API key as ``?key=``
(mobsf/StaticAnalyzer/views/common/firebase.py). A pattern file can end up
in a repository or a report, so it must not carry keys or tokens.

MobSF's Firebase checks send live requests to the app's back end. That is a
property of MobSF, not of this importer, which only reads the saved report.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from .. import jsonfile

COMMON_DOMAINS = {
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "www.apache.org",
    "apache.org",
    "www.google.com",
    "google.com",
    "play.google.com",
    "developer.android.com",
    "android.com",
    "www.android.com",
    "goo.gl",
    "github.com",
    "www.example.com",
    "example.com",
    "localhost",
    "schemas.microsoft.com",
    "purl.org",
    "json-schema.org",
    "www.googleapis.com",
    "googleapis.com",
    "plus.google.com",
    "accounts.google.com",
}
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$")
_FIREBASE_HOST = re.compile(r"https?://(?P<host>(?:[A-Za-z0-9-]+\.)+(?:firebaseio|firebaseapp)\.com)(?![A-Za-z0-9.-])", re.IGNORECASE)


def _strings(value) -> list[str]:
    """Collect strings from MobSF's mixed list/dict shapes."""
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for key in ("urls", "url", "emails", "email"):
            if key in value:
                found += _strings(value[key])
    elif isinstance(value, list):
        for item in value:
            found += _strings(item)
    return found


def _texts(value) -> list[str]:
    """Every string inside a value, at any depth."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _texts(item)]
    if isinstance(value, list):
        return [text for item in value for text in _texts(item)]
    return []


def firebase_hosts(value) -> list[str]:
    """Firebase hosts named in ``firebase_urls``: plain URL strings (older reports) or 4.6.5 findings."""
    return sorted({m.group("host").lower() for text in _texts(value) for m in _FIREBASE_HOST.finditer(text)})


def without_query(url: str) -> str:
    """The URL without its query string and fragment, where keys and tokens usually sit."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.split("?", 1)[0].split("#", 1)[0]
    return parts._replace(query="", fragment="").geturl()


def indicators(report: dict, max_items: int = 200, min_length: int = 6) -> dict:
    package = report.get("package_name") or report.get("packagename") or ""
    app_name = report.get("app_name") or ""
    domains_field = report.get("domains") or {}
    domains = list(domains_field.keys()) if isinstance(domains_field, dict) else _strings(domains_field)
    domains = sorted({d.strip().lower() for d in domains if _DOMAIN_RE.match(d.strip()) and d.strip().lower() not in COMMON_DOMAINS})
    urls = []
    for url in _strings(report.get("urls") or []):
        url = without_query(url.strip())
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if len(url) >= min_length and host and host not in COMMON_DOMAINS:
            urls.append(url)
    emails = sorted({e.strip() for e in _strings(report.get("emails") or []) if "@" in e and len(e) >= min_length})
    firebase = firebase_hosts(report.get("firebase_urls") or [])
    return {
        "package": package,
        "app_name": app_name,
        "domains": domains[:max_items],
        "urls": sorted(set(urls))[:max_items],
        "emails": emails[:max_items],
        "firebase": firebase[:max_items],
    }


def pattern_document(found: dict, origin: str = "MobSF report") -> dict:
    package = found["package"] or "unknown.app"
    category = f"app:{package}"
    entries = []

    def add(kind: str, literal: str, description: str) -> None:
        entries.append(
            {
                "name": f"mobsf:{package}:{kind}:{len(entries) + 1}",
                "category": category,
                "literal": literal,
                "description": description,
                "source": origin,
                "default": True,
            }
        )

    if found["package"]:
        add("package", found["package"], "package name of the app")
    for domain in found["domains"]:
        add("domain", domain, "domain referenced in the app's code")
    for url in found["urls"]:
        add("url", url, "URL referenced in the app's code")
    for email in found["emails"]:
        add("email", email, "email address referenced in the app's code")
    for host in found["firebase"]:
        add("firebase", host, "Firebase host named in MobSF's Firebase findings")
    return {
        "schema": "limereport-patterns/1",
        "description": f"App indicators for {found['app_name'] or package} imported from MobSF. Literal searches, 8-bit and UTF-16LE.",
        "patterns": entries,
    }


MAX_REPORT_BYTES = 64 * 1024 * 1024  # as indicator_file.MAX_BYTES; json.loads needs many times the file's size


def import_report(report_path: str | Path, out_path: str | Path, max_items: int = 200) -> dict:
    size = Path(report_path).stat().st_size
    if size > MAX_REPORT_BYTES:
        raise ValueError(f"{report_path} is {size:,} bytes, above the limit of {MAX_REPORT_BYTES:,} for a report")
    raw = Path(report_path).read_bytes()
    try:
        report = jsonfile.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{report_path} is not a MobSF JSON report ({type(error).__name__}: "
                         f"{str(error)[:200]})") from None
    if not isinstance(report, dict):
        raise ValueError(f"{report_path} is not a MobSF JSON report (expected an object at the top level)")
    found = indicators(report, max_items=max_items)
    origin = f"MobSF report {Path(report_path).name} (sha256 {hashlib.sha256(raw).hexdigest()[:16]}...)"
    document = pattern_document(found, origin)
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(document, indent=2), encoding="utf-8")
    return {"package": found["package"], "patterns": len(document["patterns"]), "out": str(out_path)}
