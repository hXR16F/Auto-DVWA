# Auto-DVWA

A Python script that automates exploitation of [DVWA](https://github.com/digininja/DVWA) vulnerabilities, end to end — login, session handling, and attacks against each vulnerability module.

> [!WARNING]
> For authorized security testing and learning only. Run this only against a DVWA instance you own and control, isolated from any network you don't fully trust (see [Setup](#setup)). Do not point this at systems you don't have explicit permission to test.

## About

> "DVWA stands for Damn Vulnerable Web Application.
\
\
It is an intentionally vulnerable web application created for cybersecurity education and security testing practice. The purpose of DVWA is not to provide a real service but to create a safe laboratory where users can study how vulnerabilities appear in web applications.
\
\
DVWA helps learners understand both offensive and defensive security concepts.
\
From an offensive security perspective, users can learn how vulnerabilities are discovered and analyzed." — [dvwa.net](https://dvwa.net/)

<p align="center">
    <picture>
        <img src="https://raw.githubusercontent.com/hXR16F/Auto-DVWA/refs/heads/main/assets/dvwa.png" alt="DVWA web interface">
    </picture>
    <br>
    <em>DVWA web interface</em>
</p>

From this project perspective – **Auto-DVWA automates the process of pwning every vulnerable module in DVWA**.

## Features

- Automatic login and session handling
- Configurable target security level (Low / Medium / High / Impossible)
- Structured, per-module exploitation coverage
- Colored, readable terminal output with a run summary at the end
- Select specific modules to run, or run all of them in one pass

### Module Coverage

| Module | Low | Medium | High | Impossible |
|:--|:--:|:--:|:--:|:--:|
| Brute Force | &check; | &check; | &check; | &check; |
| Command Injection | &check; | &check; | &check; | &cross; |
| CSRF | &check; | &check; | &check; | &cross; |
| File Inclusion | | | | |
| File Upload | | | | |
| Insecure CAPTCHA | | | | |
| SQL Injection | &check; | &check; | &check; | &cross; |
| SQL Injection (Blind) | | | | |
| Weak Session IDs | | | | |
| XSS (DOM) | | | | |
| XSS (Reflected) | &check; | &check; | &check; | &cross; |
| XSS (Stored) | | | | |
| CSP Bypass | | | | |
| JavaScript Attacks | | | | |
| Authorisation Bypass | | | | |
| Open HTTP Redirect | | | | |
| Cryptography | | | | |
| API | | | | |

## Requirements

- Python 3.x
- A running DVWA instance (see below)

## Setup

Auto-DVWA needs a target DVWA instance to run against. Example using Docker Compose (DVWA, MariaDB, and an automatic database setup step):

```bash
docker compose up -d
```

Then install the Python dependencies required by `auto_dvwa.py`:

```bash
pip install -r requirements.txt
```

Some modules use [Playwright](https://playwright.dev/) for browser-based testing. This is optional — it's only required if you plan to run those modules — and needs a one-time browser download:

```bash
playwright install chromium
```

## Usage

```bash
python auto_dvwa.py --url http://127.0.0.1:8080 --username admin --password password --security low
```

> [!NOTE]
> If you pass `--url http://localhost:8080`, Auto-DVWA rewrites it to `127.0.0.1:8080` automatically. DVWA's session cookie doesn't survive a round trip through `localhost` in Python's `requests` library, so using the IP keeps the login session working.

List the available modules without running anything:

```bash
python auto_dvwa.py --list-modules
```

Run only specific modules:

```bash
python auto_dvwa.py --url http://127.0.0.1:8080 --modules sqli,xss_reflected,csrf
```

> [!NOTE]
> The `csrf` module serves a fake website from the target's host on `--csrf-port` (default `8484`), changes the target account's password to `Pwned123`, verifies it with a fresh login, then restores the original password. If a run is interrupted mid-module, the password may be left as `Pwned123`.

### Options

| Flag | Description |
|------|-------------|
| `--url` | Base URL of the DVWA instance (required) |
| `--username` / `--password` | DVWA login credentials (default: `admin` / `password`) |
| `--security` | Security level: `low`, `medium`, `high`, `impossible` (default: `low`) |
| `--modules` | Comma-separated list of modules to run (e.g. `sqli,xss_reflected,csrf`). Omit to run all modules. |
| `--csrf-port` | Port for the fake website spawned by the `csrf` module (default: `8484`) |
| `--list-modules` | List all available module names and exit |

## Disclaimer

This tool is intended for educational use against intentionally vulnerable applications like DVWA. The author is not responsible for misuse. Only use this against systems you own or have explicit written authorization to test.

## License

MIT License
