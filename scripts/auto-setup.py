import re
import requests

BASE = "http://localhost:8080"
s = requests.Session()
s.cookies.set("security", "impossible")

def token(path):
    html = s.get(f"{BASE}/{path}").text
    return re.search(r"user_token['\"]\s+value=['\"]([^'\"]+)", html).group(1)

# Login
r = s.post(f"{BASE}/login.php", data={
    "username": "dvwa",
    "password": "p@ssw0rd",
    "Login": "Login",
    "user_token": token("login.php"),
})

# Create / Reset Database
r = s.post(f"{BASE}/setup.php", data={
    "create_db": "Create / Reset Database",
    "user_token": token("setup.php"),
})

print(r)
