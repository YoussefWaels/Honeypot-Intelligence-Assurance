"""Run one bounded SSH authentication session using the image's Twisted Conch."""

import base64
import json
import resource
import sys

from twisted.conch.ssh import connection, transport, userauth
from twisted.internet import defer, endpoints, task


class LabAuthentication(userauth.SSHUserAuthClient):
    preferredOrder = [b"password"]

    def __init__(self, username, ssh_connection, password):
        super().__init__(username, ssh_connection)
        self.passwords = iter((password + b"-invalid", password))
        self.attempts = 0

    def getPassword(self, prompt=None):
        password = next(self.passwords, None)
        if password is None:
            return None
        self.attempts += 1
        return defer.succeed(password)


class LabConnection(connection.SSHConnection):
    authenticated = False

    def serviceStarted(self):
        # The SSH connection service starts only after authentication succeeds.
        self.authenticated = True
        self.transport.loseConnection()


class LabTransport(transport.SSHClientTransport):
    def __init__(self, settings, finished):
        super().__init__()
        self.finished = finished
        self.host_keys = {base64.b64decode(key) for key in settings["host_keys"]}
        self.connection = LabConnection()
        self.authentication = LabAuthentication(
            settings["username"].encode(), self.connection, settings["password"].encode()
        )

    def verifyHostKey(self, hostKey, fingerprint):
        if hostKey not in self.host_keys:
            return defer.fail(RuntimeError("Cowrie host key does not match the lab's public keys"))
        return defer.succeed(True)

    def connectionSecure(self):
        self.client_ip = self.transport.getHost().host
        self.requestService(self.authentication)

    def connectionLost(self, reason):
        super().connectionLost(reason)
        if self.finished.called:
            return
        if not self.connection.authenticated or self.authentication.attempts != 2:
            self.finished.errback(RuntimeError("Expected exactly two password attempts and authentication success"))
            return
        self.finished.callback(
            {
                "password_attempts": self.authentication.attempts,
                "authenticated": True,
                "client_ip": self.client_ip,
                "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        )


def main(reactor, settings):
    finished = defer.Deferred()
    client = LabTransport(settings, finished)
    endpoint = endpoints.TCP4ClientEndpoint(reactor, settings["address"], 2222, timeout=5)
    result = endpoints.connectProtocol(endpoint, client)
    result.addCallback(lambda _: finished)
    result.addTimeout(20, reactor)
    result.addCallback(lambda summary: print(json.dumps(summary)))
    return result


if __name__ == "__main__":
    task.react(main, (json.load(sys.stdin),))
