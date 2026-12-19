"""Triage normalized JSONL events using a documented sliding window."""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import ipaddress


def _parse_time(value):
    try:
        time = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if time.tzinfo is None:
            raise ValueError
        return time.astimezone(timezone.utc)
    except ValueError as exc:
        raise ValueError("timestamp must be ISO 8601 with a timezone") from exc


def analyze(events, threshold=5, minutes=10):
    if threshold < 2 or minutes < 1:
        raise ValueError("threshold must be >= 2 and minutes >= 1")
    auth = []
    alerts = []
    for index, event in enumerate(events, 1):
        event_id = str(event.get("event_id", ""))
        if event_id not in {"4624", "4625"} and event.get("action") not in {"deny", "block"}:
            continue
        try:
            time = _parse_time(event.get("timestamp"))
            source = str(ipaddress.ip_address(event.get("source_ip")))
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Event {index}: invalid timestamp or source_ip") from exc
        if event_id in {"4624", "4625"}:
            user = event.get("user")
            if not isinstance(user, str) or not user.strip():
                raise ValueError(f"Event {index}: authentication event requires user")
            auth.append((time, index, source, user.casefold(), event_id))
        else:
            alerts.append({
                "rule": "firewall_block", "severity": "informational",
                "source_ip": source, "timestamp": time.isoformat(),
                "reason": "A network control reported a block; confirm the action and other sessions.",
            })
    windows = defaultdict(deque)
    span = timedelta(minutes=minutes)
    notified = set()
    for time, _, source, user, event_id in sorted(auth):
        window = windows[source]
        while window and time - window[0][0] > span:
            window.popleft()
        if len(window) < threshold:
            notified.discard(source)
        if event_id == "4625":
            window.append((time, user))
            if len(window) >= threshold and source not in notified:
                accounts = sorted({entry[1] for entry in window})
                alerts.append({
                    "rule": "repeated_auth_failures", "severity": "medium",
                    "source_ip": source, "timestamp": time.isoformat(),
                    "count": len(window), "accounts": accounts, "window_minutes": minutes,
                    "reason": "Repeated authentication failures; validate possible brute force or password spray.",
                })
                notified.add(source)
        elif sum(entry[1] == user for entry in window) >= threshold:
            alerts.append({
                "rule": "success_after_failures", "severity": "high",
                "source_ip": source, "timestamp": time.isoformat(), "account": user,
                "reason": "Successful sign-in after repeated failures for this account; verify user and session.",
            })
    return sorted(alerts, key=lambda alert: (alert["timestamp"], alert["rule"]))
