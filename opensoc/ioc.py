"""Normalize indicators and look up exact matches in a local reference dataset."""
import ipaddress
import re


def normalize(value):
    if not isinstance(value, str):
        raise ValueError("Indicator must be a string")
    value = value.strip().lower()
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", value):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)], value
    value = value.removesuffix(".")
    if len(value) <= 253 and re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", value
    ):
        return "domain", value
    raise ValueError(f"Unsupported indicator: {value!r}")


def enrich(value, records):
    kind, canonical = normalize(value)
    if not isinstance(records, list):
        raise ValueError("Reference data must contain a JSON array")
    matches = []
    for record in records:
        if not isinstance(record, dict) or "indicator" not in record:
            raise ValueError("Reference records require an indicator")
        if normalize(record["indicator"]) == (kind, canonical):
            matches.append(record)
    return {
        "indicator": canonical,
        "type": kind,
        "status": "match" if matches else "unknown",
        "matches": matches,
        "note": "Local reference only; a match is not proof of compromise and unknown is not safe.",
    }
