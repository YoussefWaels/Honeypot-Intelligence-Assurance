"""Make bounded failed SSH logins against the disposable Cowrie, one connection each."""

import json
import sys

sys.path.insert(0, "/lab")
from ssh_lab_client import LabTransport
from twisted.internet import defer, endpoints, task


class FailedLogin(LabTransport):
    def __init__(self, settings, finished):
        super().__init__(settings, finished)
        self.authentication.passwords = iter((b"synthetic-invalid",))

    def connectionLost(self, reason):
        if not self.finished.called:
            if self.connection.authenticated or self.authentication.attempts != 1:
                self.finished.errback(RuntimeError("Expected exactly one rejected password"))
            else:
                self.finished.callback(None)


@defer.inlineCallbacks
def main(reactor, settings):
    for _ in range(settings["count"]):
        finished = defer.Deferred()
        client = FailedLogin(settings, finished)
        endpoint = endpoints.TCP4ClientEndpoint(reactor, settings["address"], 2222, timeout=5)
        yield endpoints.connectProtocol(endpoint, client)
        finished.addTimeout(15, reactor)
        yield finished


if __name__ == "__main__":
    task.react(main, (json.load(sys.stdin),))
