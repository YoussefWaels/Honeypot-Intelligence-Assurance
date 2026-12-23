"""Check strict Python TLS from a temporary client on the ingestion network."""

import subprocess

from generate_secrets import DIRECTORY
from offline import IMAGE


CA = DIRECTORY / "tls-v2" / "ca.pem"
PROBE = """
import http.client
import socket
import ssl
import sys

print('Python', sys.version.split()[0])
context = ssl.create_default_context(cafile='/run/ca.pem')
context.verify_flags |= ssl.VERIFY_X509_STRICT
connection = http.client.HTTPSConnection('backend-ingestion', 8443, context=context, timeout=5)
connection.request('GET', '/health')
response = connection.getresponse()
if response.status != 200:
    raise RuntimeError('Trusted HTTPS health request failed')
response.read()
connection.close()

for hostname, ca_file in [('wrong.invalid', '/run/ca.pem'), ('backend-ingestion', None)]:
    invalid_context = ssl.create_default_context(cafile=ca_file)
    invalid_context.verify_flags |= ssl.VERIFY_X509_STRICT
    try:
        with socket.create_connection(('backend-ingestion', 8443), timeout=5) as raw:
            with invalid_context.wrap_socket(raw, server_hostname=hostname):
                pass
    except ssl.SSLCertVerificationError:
        continue
    raise RuntimeError('Incorrect hostname or untrusted CA was accepted')
print('Strict TLS verified; untrusted CA and incorrect hostname rejected')
"""


if __name__ == "__main__":
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--pull",
            "never",
            "--network",
            "hia-cowrie-lab_ingestion_lab",
            "--dns",
            "127.0.0.1",
            "--user",
            "999:999",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "64m",
            "--memory-swap",
            "64m",
            "--cpus",
            "0.25",
            "--pids-limit",
            "32",
            "--tmpfs",
            "/cowrie/cowrie-git/etc:ro,size=1m,noexec,nosuid,nodev",
            "--tmpfs",
            "/cowrie/cowrie-git/var:ro,size=1m,noexec,nosuid,nodev",
            "--mount",
            f"type=bind,source={CA},target=/run/ca.pem,readonly",
            "--entrypoint",
            "/cowrie/cowrie-env/bin/python3",
            IMAGE,
            "-",
        ],
        input=PROBE.encode(),
        check=True,
    )
