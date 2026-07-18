#!/usr/bin/env python3
"""
bruteforce-login-detector
--------------------------
Parse SSH (sshd) and web application auth logs, group failed logins by
IP / user / time window, and classify the attack pattern:

  * brute force        - many failed attempts against one IP+user pair
  * credential stuffing - one source IP failing across many distinct users
  * password spray      - one user targeted from many distinct source IPs

Emits recommended lockout / rate-limit thresholds and a ready-to-use
fail2ban-style filter + jail snippet.

Educational, defensive, and authorised use only. Standard library only.

Author: Arpit Gupta
"""

from __future__ import annotations

import argparse
import collections
import datetime as _dt
import json
import os
import re
import sys

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
     "Nov", "Dec"], 1)}

# sshd syslog
SSH_FAIL_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
SSH_OK_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Accepted password for "
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")

# structured web auth (key=value)
WEB_TS_RE = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
WEB_RESULT_RE = re.compile(r"result=(?P<result>\w+)", re.IGNORECASE)
WEB_USER_RE = re.compile(r"user=(?P<user>\S+)", re.IGNORECASE)
WEB_IP_RE = re.compile(r"(?:src|ip)=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
                       re.IGNORECASE)

FAIL_WORDS = {"fail", "failed", "failure", "denied", "invalid", "401", "403"}
OK_WORDS = {"success", "ok", "accepted", "200"}


def parse_line(line: str, year: int):
    m = SSH_FAIL_RE.search(line) or SSH_OK_RE.search(line)
    if m:
        d = m.groupdict()
        ok = SSH_OK_RE.search(line) is not None
        try:
            dt = _dt.datetime(year, _MONTHS[d["mon"]], int(d["day"]),
                              *[int(x) for x in d["time"].split(":")])
        except (ValueError, KeyError):
            dt = None
        return {"ip": d["ip"], "user": d["user"], "dt": dt,
                "result": "success" if ok else "fail", "source": "sshd"}

    if "result=" in line.lower():
        res = WEB_RESULT_RE.search(line)
        usr = WEB_USER_RE.search(line)
        ip = WEB_IP_RE.search(line)
        ts = WEB_TS_RE.search(line)
        if not (res and usr and ip):
            return None
        rv = res.group("result").lower()
        result = "success" if rv in OK_WORDS else \
            ("fail" if rv in FAIL_WORDS else rv)
        dt = None
        if ts:
            try:
                dt = _dt.datetime.strptime(
                    ts.group("ts").replace("T", " "), "%Y-%m-%d %H:%M:%S")
            except ValueError:
                dt = None
        return {"ip": ip.group("ip"), "user": usr.group("user"), "dt": dt,
                "result": result, "source": "web"}
    return None


def parse_logs(paths: list[str], year: int) -> list[dict]:
    events = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                ev = parse_line(line, year)
                if ev:
                    events.append(ev)
    return events


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

def classify(events, cfg) -> list[dict]:
    fails = [e for e in events if e["result"] == "fail"]
    successes = {(e["ip"], e["user"]) for e in events
                 if e["result"] == "success"}
    findings = []

    # Brute force: (ip, user) with many failures.
    pair_fail = collections.Counter((e["ip"], e["user"]) for e in fails)
    for (ip, user), n in pair_fail.items():
        if n >= cfg["bruteforce_threshold"]:
            compromised = (ip, user) in successes
            findings.append({
                "type": "brute_force",
                "severity": "critical" if compromised else "high",
                "ip": ip, "user": user, "attempts": n,
                "compromised": compromised,
                "detail": f"{n} failed logins against user '{user}' from "
                          f"{ip}" + (" FOLLOWED BY A SUCCESS (likely "
                          "compromised)" if compromised else "") + ".",
            })

    # Credential stuffing: one IP, many distinct users.
    users_by_ip = collections.defaultdict(set)
    for e in fails:
        users_by_ip[e["ip"]].add(e["user"])
    for ip, users in users_by_ip.items():
        if len(users) >= cfg["stuffing_user_threshold"]:
            findings.append({
                "type": "credential_stuffing",
                "severity": "high",
                "ip": ip, "user_count": len(users),
                "users": sorted(users),
                "detail": f"{ip} failed logins across {len(users)} distinct "
                          f"users - consistent with credential stuffing.",
            })

    # Password spray: one user, many distinct IPs.
    ips_by_user = collections.defaultdict(set)
    for e in fails:
        ips_by_user[e["user"]].add(e["ip"])
    for user, ips in ips_by_user.items():
        if len(ips) >= cfg["spray_ip_threshold"]:
            findings.append({
                "type": "password_spray",
                "severity": "high",
                "user": user, "ip_count": len(ips),
                "ips": sorted(ips),
                "detail": f"User '{user}' targeted from {len(ips)} distinct "
                          f"source IPs - consistent with a distributed "
                          f"password spray.",
            })

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 4))
    return findings


def peak_rate(events, window_s: int) -> tuple[int, str]:
    """Highest number of failed attempts from any single IP in a window."""
    fails = [e for e in events if e["result"] == "fail" and e["dt"]]
    if not fails:
        return 0, "n/a"
    by_ip = collections.defaultdict(list)
    for e in fails:
        by_ip[e["ip"]].append(e["dt"])
    best = (0, "n/a")
    for ip, times in by_ip.items():
        times.sort()
        i = 0
        for j in range(len(times)):
            while (times[j] - times[i]).total_seconds() > window_s:
                i += 1
            count = j - i + 1
            if count > best[0]:
                best = (count, ip)
    return best


# --------------------------------------------------------------------------- #
# Recommendations & fail2ban snippet
# --------------------------------------------------------------------------- #

def recommendations(events, findings, cfg):
    peak, peak_ip = peak_rate(events, cfg["window"])
    maxretry = min(cfg["bruteforce_threshold"], 5)
    recs = [
        f"Account lockout: lock (or step-up MFA) after {maxretry} consecutive "
        f"failed attempts per user.",
        f"Rate limit: throttle a source IP to <= {maxretry} login attempts per "
        f"{cfg['window']} seconds (observed peak was {peak} from "
        f"{peak_ip}).",
        "Ban policy: temporarily block offending IPs (e.g. 1 hour), escalating "
        "on repeat offences.",
        "Enforce MFA and disable password auth for SSH where feasible "
        "(key-based only).",
    ]
    if any(f["type"] == "password_spray" for f in findings):
        recs.append("Password spray seen: enforce a strong password policy and "
                    "monitor per-user failures across IPs, not just per-IP.")
    if any(f.get("compromised") for f in findings):
        recs.append("Likely account compromise: force password reset and review "
                    "session/audit logs for the affected account.")
    return recs, peak, peak_ip


def fail2ban_snippet(cfg, maxretry):
    return f"""# --- fail2ban filter: /etc/fail2ban/filter.d/custom-login.conf ---
[Definition]
failregex = ^.*sshd\\[\\d+\\]: Failed password for (?:invalid user )?\\S+ from <HOST>.*$
            ^.*result=(?:fail|failed|denied) .*(?:src|ip)=<HOST>.*$
ignoreregex =

# --- fail2ban jail: /etc/fail2ban/jail.d/custom-login.local ---
[custom-login]
enabled  = true
filter   = custom-login
maxretry = {maxretry}
findtime = {cfg['window']}
bantime  = 3600
action   = iptables-multiport[name=login, port="22,80,443"]"""


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def render(events, findings, recs, peak, peak_ip, cfg):
    fails = sum(1 for e in events if e["result"] == "fail")
    L = []
    L.append("=" * 70)
    L.append("  BRUTE-FORCE / LOGIN ATTACK DETECTION REPORT")
    L.append("=" * 70)
    L.append(f"Events parsed : {len(events)}  (failed: {fails})")
    L.append(f"Window        : {cfg['window']}s   "
             f"Peak fails/IP/window: {peak} ({peak_ip})")
    L.append(f"Findings      : {len(findings)}")
    L.append("")
    L.append("-" * 70)
    L.append("  DETECTIONS")
    L.append("-" * 70)
    if not findings:
        L.append("  No login-attack patterns detected.")
    for i, f in enumerate(findings, 1):
        label = f["type"].replace("_", " ").upper()
        L.append(f"[{i}] ({f['severity'].upper()}) {label}")
        L.append(f"    {f['detail']}")
        if f["type"] == "credential_stuffing":
            L.append(f"    Users: {', '.join(f['users'])}")
        if f["type"] == "password_spray":
            L.append(f"    Source IPs: {', '.join(f['ips'])}")
        L.append("")
    L.append("-" * 70)
    L.append("  RECOMMENDATIONS")
    L.append("-" * 70)
    for r in recs:
        L.append(f"  - {r}")
    L.append("")
    L.append("-" * 70)
    L.append("  FAIL2BAN SNIPPET")
    L.append("-" * 70)
    L.append(fail2ban_snippet(cfg, min(cfg["bruteforce_threshold"], 5)))
    L.append("=" * 70)
    return "\n".join(L)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

DEFAULT_CFG = {
    "bruteforce_threshold": 5,
    "stuffing_user_threshold": 5,
    "spray_ip_threshold": 3,
    "window": 300,
}


def run(paths, year, cfg, as_json):
    events = parse_logs(paths, year)
    findings = classify(events, cfg)
    recs, peak, peak_ip = recommendations(events, findings, cfg)
    if as_json:
        print(json.dumps({
            "events": len(events),
            "failed": sum(1 for e in events if e["result"] == "fail"),
            "findings": findings,
            "recommendations": recs,
            "fail2ban": fail2ban_snippet(cfg, min(cfg["bruteforce_threshold"],
                                                  5)),
        }, indent=2))
    else:
        print(render(events, findings, recs, peak, peak_ip, cfg))
    return findings


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(
        description="Brute-force / credential-stuffing / password-spray "
                    "detector (educational, defensive use only)."
    )
    p.add_argument("logs", nargs="*", help="Auth log file(s) to analyse")
    p.add_argument("--year", type=int, default=_dt.date.today().year,
                   help="Year for syslog timestamps (default: current)")
    p.add_argument("--bruteforce-threshold", type=int,
                   default=DEFAULT_CFG["bruteforce_threshold"])
    p.add_argument("--stuffing-user-threshold", type=int,
                   default=DEFAULT_CFG["stuffing_user_threshold"])
    p.add_argument("--spray-ip-threshold", type=int,
                   default=DEFAULT_CFG["spray_ip_threshold"])
    p.add_argument("--window", type=int, default=DEFAULT_CFG["window"],
                   help="Rate-limit window in seconds (default 300)")
    p.add_argument("--json", action="store_true", help="Emit JSON")
    p.add_argument("--demo", action="store_true",
                   help="Analyse the bundled sample logs")
    args = p.parse_args(argv)

    cfg = dict(DEFAULT_CFG)
    cfg["bruteforce_threshold"] = args.bruteforce_threshold
    cfg["stuffing_user_threshold"] = args.stuffing_user_threshold
    cfg["spray_ip_threshold"] = args.spray_ip_threshold
    cfg["window"] = args.window

    if args.demo:
        paths = [os.path.join(here, "samples", "sshd.log"),
                 os.path.join(here, "samples", "web_login.log")]
        if not args.json:
            print(f"[demo] analysing "
                  f"{', '.join(os.path.basename(p) for p in paths)}\n")
        run(paths, 2026, cfg, args.json)
        return 0

    if not args.logs:
        p.error("provide one or more log files, or use --demo")
    run(args.logs, args.year, cfg, args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
