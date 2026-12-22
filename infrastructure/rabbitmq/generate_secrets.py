"""Create distinct local RabbitMQ credentials without overwriting an existing identity."""
from pathlib import Path
import subprocess

DIRECTORY = Path(__file__).resolve().parent / 'secrets'
IMAGE = 'cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284'
SOURCE = r'''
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
'''
if __name__ == '__main__':
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(DIRECTORY.iterdir()):
        raise SystemExit('RabbitMQ secret directory is not empty; refusing to replace credentials')
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '999:999', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('RabbitMQ credentials generated locally.')
