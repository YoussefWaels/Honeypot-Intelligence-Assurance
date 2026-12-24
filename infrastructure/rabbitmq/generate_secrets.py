"""Create distinct local RabbitMQ credentials without overwriting an existing identity."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from offline import run_offline  # noqa: E402

DIRECTORY = Path(__file__).resolve().parent / "secrets"
SOURCE = r"""
import base64, hashlib, json, os, secrets
from pathlib import Path
os.umask(0o027)
directory = Path('/output')
if any(directory.iterdir()):
    raise SystemExit('RabbitMQ secret directory is not empty; refusing to replace credentials')
def user(name):
    password = secrets.token_urlsafe(32)
    salt = secrets.token_bytes(4)
    digest = base64.b64encode(salt + hashlib.sha256(salt + password.encode()).digest()).decode()
    (directory / (name + '.password')).write_text(password, encoding='utf8')
    return {'name': name, 'password_hash': digest, 'hashing_algorithm': 'rabbit_password_hashing_sha256', 'tags': []}
users = [user('hia-app'), user('hia-verify'), user('hia-inspect')]
definitions = {'users': users, 'vhosts': [{'name': 'hia'}], 'permissions': [
    {'user':'hia-app','vhost':'hia','configure':'^hia\\.raw(\\..*)?$', 'write':'^hia\\.raw(\\..*)?$', 'read':'^hia\\.raw\\.exchange$'},
    {'user':'hia-verify','vhost':'hia','configure':'^hia\\.verify\\.', 'write':'^hia\\.verify\\.', 'read':'^hia\\.verify\\.'},
    {'user':'hia-inspect','vhost':'hia','configure':'^$', 'write':'^$', 'read':'^hia\\.raw\\.events$'}]}
(directory / 'definitions.json').write_text(json.dumps(definitions), encoding='utf8')
"""
if __name__ == "__main__":
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(DIRECTORY.iterdir()):
        raise SystemExit("RabbitMQ secret directory is not empty; refusing to replace credentials")
    run_offline(SOURCE, DIRECTORY)
    print("RabbitMQ credentials generated locally.")
