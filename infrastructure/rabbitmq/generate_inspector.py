"""Add a read-only production-queue inspector without replacing existing identities."""
import subprocess
from generate_secrets import DIRECTORY, IMAGE

SOURCE = r'''
import base64, hashlib, json, os, secrets
from pathlib import Path
os.umask(0o027)
d = Path('/output')
p = d / 'definitions.json'
x = json.loads(p.read_text())
password_path = d / 'hia-inspect.password'
if password_path.exists() or any(u['name'] == 'hia-inspect' for u in x['users']):
    raise SystemExit('Inspector identity already exists or is incomplete; refusing to overwrite')
password = secrets.token_urlsafe(32)
salt = secrets.token_bytes(4)
digest = base64.b64encode(salt + hashlib.sha256(salt + password.encode()).digest()).decode()
x['users'].append({'name':'hia-inspect','password_hash':digest, 'hashing_algorithm':'rabbit_password_hashing_sha256','tags':[]})
x['permissions'].append({'user':'hia-inspect','vhost':'hia','configure':'^$', 'write':'^$', 'read':'^hia\\.raw\\.events$'})
with password_path.open('x') as f: f.write(password)
temporary = d / '.definitions-inspector.tmp'
with temporary.open('x') as f: json.dump(x, f)
os.replace(temporary, p)
'''
if __name__ == '__main__':
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '999:999', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('Read-only queue inspector identity created; recreate only RabbitMQ to import it.')
