# bruteforce-login-detector

**Classify login attacks from auth logs — brute force vs credential stuffing vs password spray — and get lockout thresholds plus a fail2ban snippet.**

## Why this project

Failed-login analysis was a recurring part of the threat-hunting and
remediation work at **CERT-In**: the same wall of "Failed password" lines can
mean very different things, and the right response depends on *which* pattern it
is. This tool parses SSH and web application auth logs, groups failed logins by
IP, user and time window, and tells the three apart — then it turns the finding
into concrete defensive controls (lockout/rate-limit thresholds and a
ready-to-paste fail2ban filter and jail).

## Features

- **Two log formats** out of the box: `sshd` syslog lines and structured
  `key=value` web auth logs (`result=`, `user=`, `src=`/`ip=`).
- **Three attack classifications**:
  - **Brute force** — many failed attempts against one IP+user pair (escalated
    to *critical* if a success follows the failures = likely compromise).
  - **Credential stuffing** — one source IP failing across many distinct users.
  - **Password spray** — one user targeted from many distinct source IPs.
- **Sliding-window peak-rate** calculation (failed attempts per IP per window)
  to ground the rate-limit recommendation in observed data.
- **Actionable recommendations** — account lockout, rate limiting, ban policy,
  MFA / key-only SSH, plus targeted advice when spray or compromise is seen.
- **fail2ban filter + jail snippet** generated from the tuned thresholds.
- Configurable thresholds and window; text or JSON output; `--demo`.

## Tech stack

Python 3.9+ (standard library only: `re`, `collections`, `datetime`,
`argparse`, `json`).

## Installation

```bash
git clone https://github.com/arpitgupta369/bruteforce-login-detector.git
cd bruteforce-login-detector
# no third-party dependencies required
python detector.py --demo
```

## Usage

Analyse the bundled sample logs:

```bash
python detector.py --demo
```

Analyse your own logs (one or many), tune thresholds, or emit JSON:

```bash
python detector.py /var/log/auth.log /var/log/app/login.log --year 2026
python detector.py auth.log --bruteforce-threshold 8 --spray-ip-threshold 4
python detector.py --demo --json
```

Expected output (excerpt):

```
[1] (CRITICAL) BRUTE FORCE
    8 failed logins against user 'admin' from 203.0.113.9 FOLLOWED BY A SUCCESS (likely compromised).

[4] (HIGH) CREDENTIAL STUFFING
    45.155.205.233 failed logins across 7 distinct users - consistent with credential stuffing.

[6] (HIGH) PASSWORD SPRAY
    User 'arpit' targeted from 5 distinct source IPs - consistent with a distributed password spray.

  FAIL2BAN SNIPPET
[custom-login]
maxretry = 5
findtime = 300
bantime  = 3600
```

## Project structure

```
bruteforce-login-detector/
├── detector.py                # parsing, classification, recs, fail2ban output
├── samples/
│   ├── sshd.log               # sample sshd auth log
│   └── web_login.log          # sample web application login log
├── README.md
├── LICENSE
└── .gitignore
```

## How the classification works

All failed events are grouped three ways in parallel: by `(ip, user)` pair for
brute force, by `ip -> {users}` for credential stuffing, and by
`user -> {ips}` for password spray. A pattern is reported when its count crosses
the corresponding threshold, so a single log can raise more than one finding
(e.g. an aggressive IP can be both brute-forcing one account and stuffing
others).

## Disclaimer

This project is for **educational, defensive, and authorised use only**. Run it
only against logs from systems you own or are explicitly authorised to monitor.
The thresholds and the generated fail2ban configuration are starting points —
validate and tune them for your environment before enforcing, so you do not
lock out legitimate users. Sample IPs and users are fictional.

---

Built by **Arpit Gupta** — [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/) · [GitHub](https://github.com/arpitgupta369)
