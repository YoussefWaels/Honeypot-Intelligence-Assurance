"""Send one harmless, marked interaction to an assessed honeypot. Runs in a short-lived container on its network.

SSH: one password login with the marker as user name, which the honeypot must reject. No session is opened.
HTTP: one GET of the honeypot's page with the marker as user agent.
FTP: one login with the marker as user name, which the honeypot must reject.
Settings arrive on standard input; the result contains only addresses, times and whether the response was expected.
"""

from datetime import datetime, timezone
import ftplib
import http.client
import json
import socket
import sys

TIMEOUT = 10
MAX_RESPONSE = 256 * 1024


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def http_request(address, port, marker):
    connection = http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    try:
        connection.connect()
        client = connection.sock.getsockname()
        connection.request("GET", "/index.html", headers={"User-Agent": marker})
        response = connection.getresponse()
        response.read(MAX_RESPONSE)
        return client, response.status == 200
    finally:
        connection.close()


def ftp_login(address, port, marker):
    with ftplib.FTP(timeout=TIMEOUT) as connection:
        connection.connect(address, port)
        client = connection.sock.getsockname()
        try:
            connection.login(marker, "synthetic-invalid")
        except ftplib.error_perm as error:
            return client, str(error).startswith("530")
        return client, False


def ssh_login(address, port, marker):
    from twisted.conch.ssh import connection, transport, userauth
    from twisted.internet import defer, endpoints, reactor

    class Authentication(userauth.SSHUserAuthClient):
        preferredOrder = [b"password"]
        attempts = 0

        def getPassword(self, prompt=None):
            if self.attempts:
                return None
            self.attempts += 1
            return defer.succeed(b"synthetic-invalid")

    class Connection(connection.SSHConnection):
        authenticated = False

        def serviceStarted(self):
            self.authenticated = True
            self.transport.loseConnection()

    class Client(transport.SSHClientTransport):
        client = None

        def verifyHostKey(self, key, fingerprint):
            # Nothing confidential is sent, and the network holds only the honeypot.
            return defer.succeed(True)

        def connectionMade(self):
            peer = self.transport.getHost()
            self.client = (peer.host, peer.port)
            super().connectionMade()

        def connectionSecure(self):
            self.session = Connection()
            self.authentication = Authentication(marker.encode(), self.session)
            self.requestService(self.authentication)

        def connectionLost(self, reason):
            super().connectionLost(reason)
            reactor.callLater(0, stop)

    client = Client()

    def stop(*_):
        if reactor.running:
            reactor.stop()

    connected = endpoints.connectProtocol(endpoints.TCP4ClientEndpoint(reactor, address, port, timeout=TIMEOUT), client)
    connected.addErrback(stop)
    reactor.callLater(2 * TIMEOUT, stop)
    reactor.run()
    if not client.client:
        raise ConnectionError("SSH connection failed")
    authentication = getattr(client, "authentication", None)
    return client.client, bool(authentication and authentication.attempts == 1 and not client.session.authenticated)


def main():
    settings = json.load(sys.stdin)
    address = socket.gethostbyname(settings["host"])
    sent = now()
    client, expected = {"http": http_request, "ftp": ftp_login, "ssh": ssh_login}[settings["service"]](
        address, settings["port"], settings["marker"]
    )
    print(
        json.dumps(
            {
                "sentAt": sent,
                "endedAt": now(),
                "clientAddress": client[0],
                "clientPort": client[1],
                "serverAddress": address,
                "serverPort": settings["port"],
                "expected": expected,
            }
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, EOFError, ftplib.Error, http.client.HTTPException, KeyError, ValueError):
        print("Controlled interaction failed.", file=sys.stderr)
        sys.exit(1)
