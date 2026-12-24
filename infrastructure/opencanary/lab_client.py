"""Run bounded synthetic HTTP and FTP requests from the isolated lab client."""

from datetime import datetime, timezone
import ftplib
import http.client
import ipaddress
import json
import resource
import sys
from urllib.parse import urlencode


def http_request(address, method, path, agent, body=None):
    connection = http.client.HTTPConnection(address, 8080, timeout=5)
    try:
        connection.connect()
        source, port = connection.sock.getsockname()
        headers = {"User-Agent": agent}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        if len(response.read(65_537)) > 65_536:
            raise RuntimeError("HTTP response exceeded the laboratory limit")
        return {"source": source, "port": port, "status": response.status, "location": response.getheader("Location")}
    finally:
        connection.close()


def ftp_attempt(address, username, password):
    client = ftplib.FTP(timeout=5)
    try:
        banner = client.connect(address, 2121)
        source, port = client.sock.getsockname()
        try:
            client.login(username, password)
        except ftplib.error_perm as error:
            return {"source": source, "port": port, "status": str(error)[:3], "banner": banner[:3]}
        raise RuntimeError("FTP unexpectedly accepted the synthetic login")
    finally:
        client.close()


def main():
    address = str(ipaddress.IPv4Address(sys.argv[1]))
    marker = "hia-stage32-" + sys.argv[2]
    username = marker
    password = "synthetic-" + marker
    started = datetime.now(timezone.utc).isoformat()
    redirect = http_request(address, "GET", "/", marker)
    page = http_request(address, "GET", "/index.html", marker)
    login = http_request(
        address, "POST", "/index.html", marker, urlencode({"username": username, "password": password})
    )
    ftp = ftp_attempt(address, username, password)
    print(
        json.dumps(
            {
                "started": started,
                "finished": datetime.now(timezone.utc).isoformat(),
                "redirect": redirect,
                "page": page,
                "login": login,
                "ftp": ftp,
                "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        )
    )


if __name__ == "__main__":
    main()
