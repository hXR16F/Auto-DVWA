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
\
From an offensive security perspective, users can learn how vulnerabilities are discovered and analyzed." — [dvwa.net](https://dvwa.net/)

From this project perspective – **Auto-DVWA automates the process of pwning every vulnerable function in DVWA**.

## Features

- Automatic login and session handling
- Configurable target security level (Low / Medium / High)
- Structured, per-module exploitation coverage
- Colored, readable terminal output with a run summary at the end
- Select specific modules to run, or run all of them in one pass

### Module Coverage

| Module | Low | Medium | High | Impossible |
|:--|:--:|:--:|:--:|:--:|
| Brute Force | [x] | [x] | [x] | [x] |
| Command Injection | [ ] | [ ] | [ ] | [ ] |
| CSRF | [ ] | [ ] | [ ] | [ ] |
| File Inclusion | [ ] | [ ] | [ ] | [ ] |
| File Upload | [ ] | [ ] | [ ] | [ ] |
| Insecure CAPTCHA | [ ] | [ ] | [ ] | [ ] |
| SQL Injection | [ ] | [ ] | [ ] | [ ] |
| SQL Injection (Blind) | [ ] | [ ] | [ ] | [ ] |
| Weak Session IDs | [ ] | [ ] | [ ] | [ ] |
| XSS (DOM) | [ ] | [ ] | [ ] | [ ] |
| XSS (Reflected) | [ ] | [ ] | [ ] | [ ] |
| XSS (Stored) | [ ] | [ ] | [ ] | [ ] |
| CSP Bypass | [ ] | [ ] | [ ] | [ ] |
| JavaScript Attacks | [ ] | [ ] | [ ] | [ ] |
| Authorisation Bypass | [ ] | [ ] | [ ] | [ ] |
| Open HTTP Redirect | [ ] | [ ] | [ ] | [ ] |
| Cryptography | [ ] | [ ] | [ ] | [ ] |
| API | [ ] | [ ] | [ ] | [ ] |

## Requirements

- Python 3.x
- A running DVWA instance (see below)

## Setup

Auto-DVWA needs a target DVWA instance to run against. Example using Docker Compose:

```bash
docker compose up -d
```

Once the containers are running, open `/setup.php` on your DVWA instance (e.g. `http://127.0.0.1:8080/setup.php`) and click **Create / Reset Database** to initialize it.

```bash
pip install -r requirements.txt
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

### Options

| Flag | Description |
|------|-------------|
| `--url` | Base URL of the DVWA instance (required) |
| `--username` / `--password` | DVWA login credentials (default: `admin` / `password`) |
| `--security` | Security level: `low`, `medium`, `high`, `impossible` (default: `low`) |
| `--modules` | Comma-separated list of modules to run (e.g. `sqli,xss_reflected,csrf`). Omit to run all modules. |
| `--list-modules` | List all available module names and exit |

## Disclaimer

This tool is intended for educational use against intentionally vulnerable applications like DVWA. The author is not responsible for misuse. Only use this against systems you own or have explicit written authorization to test.

## License

MIT License
