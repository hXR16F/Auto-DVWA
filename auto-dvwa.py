#!/usr/bin/env python3
"""
Auto-DVWA
---------
Automates exploitation of DVWA (Damn Vulnerable Web Application) vulnerability
modules — handling login, session management, and per-module attacks end to end.

For authorized security testing and learning only. Run this only against a
DVWA instance you own and control. Do not use against systems you don't have
explicit permission to test.
"""

import argparse
import re
import requests
import sys
import time


class Color:
    # Styles
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # FG
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    # Bright FG
    BRIGHT_BLACK = "\033[90m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"


BANNER = rf"""{Color.GREEN}{Color.BOLD}
▄████▄ ▄▄ ▄▄ ▄▄▄▄▄▄ ▄▄▄      ████▄  ██  ██ ██     ██ ▄████▄
██▄▄██ ██ ██   ██  ██▀██ ▄▄▄ ██  ██ ██▄▄██ ██ ▄█▄ ██ ██▄▄██
██  ██ ▀███▀   ██  ▀███▀     ████▀   ▀██▀   ▀██▀██▀  ██  ██


{Color.RESET}{Color.DIM}          Automated DVWA Exploitation Toolkit{Color.RESET}
"""


def banner():
    print(BANNER)


def info(msg):
    print(f"{Color.BLUE}[•]{Color.RESET} {msg}")


def success(msg):
    print(f"{Color.GREEN}[✓] {msg}{Color.RESET}")


def error(msg):
    print(f"{Color.RED}[✗] {msg}{Color.RESET}")


def warn(msg):
    print(f"{Color.YELLOW}[!] {msg}{Color.RESET}")


def step(msg):
    print(f"{Color.CYAN}[➜]{Color.RESET} {msg}")


def section(title):
    line = "─" * 60
    print(f"\n{Color.BOLD}{Color.CYAN}{line}\n {title}\n{line}{Color.RESET}")


def login(url, username, password):
    """Log into DVWA and return a session."""
    s = requests.Session()

    html = s.get(f"{url}/login.php").text
    token = re.search(r"user_token['\"]\s+value=['\"]([^'\"]+)", html).group(1)

    s.post(f"{url}/login.php", data={
        "username": username,
        "password": password,
        "Login": "Login",
        "user_token": token,
    })

    return s


def set_security(session, url, level):
    """Set DVWA's security level: low | medium | high."""
    pass


def brute_force(session, url):
    pass


def command_injection(session, url):
    pass


def csrf(session, url):
    pass


def file_inclusion(session, url):
    pass


def file_upload(session, url):
    pass


def insecure_captcha(session, url):
    pass


def sqli(session, url):
    pass


def sqli_blind(session, url):
    pass


def weak_session_ids(session, url):
    pass


def xss_dom(session, url):
    pass


def xss_reflected(session, url):
    pass


def xss_stored(session, url):
    pass


def csp_bypass(session, url):
    pass


def javascript_attacks(session, url):
    pass


def authorisation_bypass(session, url):
    pass


def open_redirect(session, url):
    pass


def cryptography(session, url):
    pass


def api(session, url):
    pass


MODULES = {
    "brute_force": brute_force,
    "command_injection": command_injection,
    "csrf": csrf,
    "file_inclusion": file_inclusion,
    "file_upload": file_upload,
    "insecure_captcha": insecure_captcha,
    "sqli": sqli,
    "sqli_blind": sqli_blind,
    "weak_session_ids": weak_session_ids,
    "xss_dom": xss_dom,
    "xss_reflected": xss_reflected,
    "xss_stored": xss_stored,
    "csp_bypass": csp_bypass,
    "javascript_attacks": javascript_attacks,
    "authorisation_bypass": authorisation_bypass,
    "open_redirect": open_redirect,
    "cryptography": cryptography,
    "api": api,
}


def main():
    parser = argparse.ArgumentParser(
        description="Auto-DVWA — automated exploitation of DVWA vulnerability modules."
    )
    parser.add_argument("--url", help="Base URL of the DVWA instance")
    parser.add_argument("--username", help="DVWA login username", default="admin")
    parser.add_argument("--password", help="DVWA login password", default="password")
    parser.add_argument(
        "--security", choices=["low", "medium", "high"], default="low",
        help="Target security level",
    )
    parser.add_argument("--modules", help="Comma-separated module names. Omit to run all.")
    parser.add_argument("--list-modules", action="store_true", help="List modules and exit")
    args = parser.parse_args()

    banner()

    if args.list_modules:
        section("Available Modules")
        for name in MODULES:
            print(f"    {name}")
        sys.exit(0)

    if not args.url:
        error("--url is required.")
        sys.exit(1)

    section("Target")
    info(f"URL:      {args.url}")
    info(f"User:     {args.username}")
    info(f"Security: {args.security}")

    section("Authentication")
    step(f"Logging in as '{args.username}'")
    session = login(args.url, args.username, args.password)
    success("Login complete")

    step(f"Setting security level to '{args.security}'")
    set_security(session, args.url, args.security)
    success("Security level set")

    selected = [m.strip() for m in args.modules.split(",")] if args.modules else list(MODULES.keys())
    unknown = [m for m in selected if m not in MODULES]
    for name in unknown:
        error(f"Unknown module: {name}")
    selected = [m for m in selected if m in MODULES]

    section(f"Running {len(selected)} Module(s)")
    results = {}

    for name in selected:
        step(f"[{name}] starting")
        start = time.time()
        try:
            result = MODULES[name](session, args.url)
            elapsed = time.time() - start
            results[name] = ("OK", elapsed)
            success(f"[{name}] finished ({elapsed:.2f}s)")
        except Exception as exc:
            elapsed = time.time() - start
            results[name] = ("FAILED", elapsed)
            error(f"[{name}] failed: {exc}")

    section("Summary")
    for name, (status, elapsed) in results.items():
        if status == "OK":
            color, marker = Color.GREEN, "✓"
        else:
            color, marker = Color.RED, "✗"
        print(f"  {color}[{marker}] {name:<22} {status:<8} {elapsed:.2f}s{Color.RESET}")

    if unknown:
        warn(f"{len(unknown)} module(s) skipped (unknown name)")

    print()
    success("Run complete.")


if __name__ == "__main__":
    main()
