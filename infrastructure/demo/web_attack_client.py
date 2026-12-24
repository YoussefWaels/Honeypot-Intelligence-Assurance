"""The web client of web_attack.py. Runs in a short-lived container on OpenCanary's isolated network; settings arrive on standard input."""

import http.client
import json
import sys
from urllib.parse import urlencode

PAGE = "/index.html"


def ask(method, tool, body=None):
    connection = http.client.HTTPConnection("opencanary", 8080, timeout=10)
    try:
        headers = {"User-Agent": tool, **({"Content-Type": "application/x-www-form-urlencoded"} if body else {})}
        connection.request(method, PAGE, body, headers)
        response = connection.getresponse()
        response.read()
        if response.status != 200:
            raise RuntimeError(f"OpenCanary answered {response.status}")
    finally:
        connection.close()


settings = json.load(sys.stdin)
ask("GET", settings["tool"])
print(f"Page opened by: {settings['tool']}", flush=True)
for username, password in settings["logins"]:
    ask("POST", settings["tool"], urlencode({"username": username, "password": password}))
    print(f"Web login:      {username}, refused", flush=True)
