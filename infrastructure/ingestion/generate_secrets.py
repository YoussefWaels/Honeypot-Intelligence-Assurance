"""Create a local CA, server identity and distinct collector token inside an offline helper."""
from pathlib import Path
import subprocess

DIRECTORY = Path(__file__).resolve().parent / 'secrets'
OUTPUT_TEMPLATE = DIRECTORY.parent.parent / 'fluent-bit' / 'http-output.conf.template'
IMAGE = 'cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284'

SOURCE = 'template = ' + repr(OUTPUT_TEMPLATE.read_text(encoding='utf-8')) + '\n' + '''
import datetime, hashlib, json, os, secrets
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
os.umask(0o027)
dest = Path('/output')
now = datetime.datetime.now(datetime.timezone.utc)
ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'HIA Laboratory CA')])
server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'backend-ingestion')])
def certificate(subject, issuer, key):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30)))
ca = (certificate(ca_name, ca_name, ca_key)
      .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
      .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
      .sign(ca_key, hashes.SHA256()))
leaf = (certificate(server_name, ca_name, server_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('backend-ingestion')]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256()))
token = secrets.token_urlsafe(32)
files = {
    'ca.pem': ca.public_bytes(serialization.Encoding.PEM),
    'server.pem': leaf.public_bytes(serialization.Encoding.PEM),
    'server-key.pem': server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    'sources.json': json.dumps([{'id':'cowrie-lab','type':'cowrie','tokenSha256':hashlib.sha256(token.encode()).hexdigest()}]).encode(),
    'http-output.conf': template.replace('@TOKEN@', token).encode(),
}
for name, contents in files.items():
    with (dest / name).open('xb') as file:
        file.write(contents)
'''

if __name__ == '__main__':
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(DIRECTORY.iterdir()):
        raise SystemExit('Secret directory is not empty; retain existing identity or explicitly rotate it.')
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '999:999', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('Laboratory TLS identity and collector credential files generated locally.')
