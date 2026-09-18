"""Offline lexical features shared by training and serving; never fetch URLs."""

import ipaddress
import math
import re
from collections import Counter
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit, urlunsplit

import tldextract

SUFFIXES = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
WORDS = (
    "secure",
    "verify",
    "account",
    "update",
    "login",
    "confirm",
    "banking",
    "signin",
    "password",
)
URL_RE = re.compile(r'https?://[^\s<>"\)]+', re.I)


def entropy(value):
    counts = Counter(value)
    return (
        -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())
        if value
        else 0.0
    )


def parse_url(value):
    if not isinstance(value, str) or not value or len(value) > 8192:
        raise ValueError("url must be a nonempty string of at most 8192 characters")
    if any(ord(c) <= 32 for c in value):
        raise ValueError("url must not contain whitespace or control characters")
    candidate = value if "://" in value else "http://" + value
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("url must use HTTP or HTTPS and include a hostname")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if not host or ":" in host and not is_ip(host):
        raise ValueError("invalid hostname")
    # Accessing .port validates its syntax and range.
    _ = parsed.port
    if not is_ip(host) and (not re.fullmatch(r"[a-z0-9.-]+", host) or ".." in host):
        raise ValueError("invalid hostname")
    return parsed, host


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def domain_group(host):
    host = host.lower().rstrip(".")
    return SUFFIXES(host).top_domain_under_public_suffix or host


def canonical_url(value):
    parsed, host = parse_url(value)
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port and parsed.port != (443 if parsed.scheme == "https" else 80):
        netloc += ":" + str(parsed.port)
    if parsed.username is not None:
        netloc = parsed.username + (":" + parsed.password if parsed.password else "") + "@" + netloc
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def url_features(value):
    parsed, host = parse_url(value)
    return {
        "url_length": len(value),
        "host_length": len(host),
        "host_entropy": entropy(host),
        "host_digits": sum(c.isdigit() for c in host),
        "host_hyphens": host.count("-"),
        "host_dots": host.count("."),
        "host_is_ip": int(is_ip(host)),
        "host_punycode": int("xn--" in host),
        "https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port is not None),
        "has_userinfo": int(parsed.username is not None),
        "path_length": len(parsed.path),
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "path_entropy": entropy(parsed.path),
        "query_length": len(parsed.query),
        "query_params": parsed.query.count("&") + bool(parsed.query),
        "percent_count": value.count("%"),
        "at_count": value.count("@"),
        "suspicious_terms": sum(w in value.lower() for w in WORDS),
    }


def validate_email(body):
    if not isinstance(body, dict):
        raise ValueError("request must be a JSON object")
    if set(body) - {"sender", "recipients", "subject", "body"}:
        raise ValueError("supported fields: sender, recipients, subject, body")
    if not isinstance(body.get("sender"), str) or "@" not in parseaddr(body["sender"])[1]:
        raise ValueError("sender must contain an email address")
    if not isinstance(body.get("recipients"), list) or any(
        not isinstance(v, str) for v in body["recipients"]
    ):
        raise ValueError("recipients must be an array of strings")
    for key in ("subject", "body"):
        if not isinstance(body.get(key), str):
            raise ValueError(f"{key} must be a string")
    if (
        sum(len(v) for v in [body["sender"], body["subject"], body["body"], *body["recipients"]])
        > 1_000_000
    ):
        raise ValueError("email text exceeds one million characters")
    return body


def email_features(body):
    validate_email(body)
    display, address = parseaddr(body["sender"])
    domain = address.rsplit("@", 1)[-1].lower()
    text = body["subject"] + "\n" + body["body"]
    links = URL_RE.findall(text)
    domains = []
    for link in links:
        try:
            domains.append(domain_group(parse_url(link)[1]))
        except ValueError:
            pass
    return {
        "sender_domain_length": len(domain),
        "sender_domain_entropy": entropy(domain),
        "sender_domain_digits": sum(c.isdigit() for c in domain),
        "sender_domain_hyphens": domain.count("-"),
        "has_display_name": int(bool(display)),
        "recipient_count": len(getaddresses(body["recipients"])),
        "subject_length": len(body["subject"]),
        "body_length": len(body["body"]),
        "link_count": len(links),
        "distinct_link_domains": len(set(domains)),
        "sender_link_mismatch": int(any(d != domain_group(domain) for d in domains)),
        "urgency_terms": len(
            re.findall(r"\b(?:urgent|immediately|suspended|expire|verify|confirm)\b", text, re.I)
        ),
        "credential_terms": len(
            re.findall(r"\b(?:password|credential|sign.?in|login|account)\b", text, re.I)
        ),
        "html_link_count": len(re.findall(r"<a\s", text, re.I)),
        "exclamation_count": text.count("!"),
    }
