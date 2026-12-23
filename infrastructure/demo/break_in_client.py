"""The SSH client of break_in.py. Runs in a short-lived container on Cowrie's isolated network; settings arrive on standard input."""

import json
import socket
import sys

from twisted.conch.ssh import channel, common, connection, transport, userauth
from twisted.internet import defer, endpoints, task

TIMEOUT = 20


class Authentication(userauth.SSHUserAuthClient):
    preferredOrder = [b"password"]

    def __init__(self, user, password, session):
        super().__init__(user, session)
        self.password = password

    def getPassword(self, prompt=None):
        # One attempt for each connection.
        password, self.password = self.password, None
        return None if password is None else defer.succeed(password)


class Command(channel.SSHChannel):
    name = b"session"

    def __init__(self, command, finished):
        super().__init__()
        self.command, self.finished = command, finished

    def channelOpen(self, data):
        self.conn.sendRequest(self, "exec", common.NS(self.command.encode()))

    def closed(self):
        if not self.finished.called:
            self.finished.callback(None)


class Session(connection.SSHConnection):
    def serviceStarted(self):
        self.transport.accepted.callback(True)


class Client(transport.SSHClientTransport):
    def __init__(self, user, password):
        self.user, self.password, self.accepted, self.closed = (
            user.encode(),
            password.encode(),
            defer.Deferred(),
            defer.Deferred(),
        )

    def verifyHostKey(self, key, fingerprint):
        # Nothing confidential is sent, and the network holds only the honeypot.
        return defer.succeed(True)

    def connectionSecure(self):
        self.session = Session()
        self.requestService(Authentication(self.user, self.password, self.session))

    def connectionLost(self, reason):
        super().connectionLost(reason)
        if not self.accepted.called:
            self.accepted.callback(False)
        self.closed.callback(None)


@defer.inlineCallbacks
def main(reactor, settings):
    address = socket.gethostbyname("cowrie")
    for password in [*settings["guesses"], settings["password"]]:
        client = Client(settings["user"], password)
        yield endpoints.connectProtocol(endpoints.TCP4ClientEndpoint(reactor, address, 2222, timeout=10), client)
        accepted = yield client.accepted.addTimeout(TIMEOUT, reactor)
        if accepted != (password == settings["password"]):
            raise RuntimeError("Cowrie gave an unexpected answer")
        print(f"Password guess: {'accepted, the attacker is in' if accepted else 'refused'}", flush=True)
        if not accepted:
            client.transport.loseConnection()
            yield client.closed
    for command in settings["commands"]:
        finished = defer.Deferred()
        client.session.openChannel(Command(command, finished))
        yield finished.addTimeout(TIMEOUT, reactor)
        print(f"Command sent:   {command}", flush=True)
    client.transport.loseConnection()
    yield client.closed


if __name__ == "__main__":
    task.react(main, (json.load(sys.stdin),))
