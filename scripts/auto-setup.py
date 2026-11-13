import os
import re
import time

import requests

BASE = os.environ.get("BASE", "http://localhost:8080")
s = requests.Session()


def wait_for_dvwa(timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if s.get(f"{BASE}/setup.php", timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise SystemExit("DVWA did not become ready in time")


def token(path):
    html = s.get(f"{BASE}/{path}").text
    return re.search(r"user_token['\"]\s+value=['\"]([^'\"]+)", html).group(1)


wait_for_dvwa()

r = s.post(f"{BASE}/setup.php", data={
    "create_db": "Create / Reset Database",
    "user_token": token("setup.php"),
})
print(f"Setup finished: HTTP {r.status_code}")
