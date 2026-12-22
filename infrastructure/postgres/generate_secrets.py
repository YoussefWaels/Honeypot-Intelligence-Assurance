"""Generate a database initialization password once, without replacing it."""
from pathlib import Path
import subprocess

DIRECTORY = Path(__file__).resolve().parent / 'secrets'
IMAGE = 'cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284'
SOURCE = r'''
import os, secrets
from pathlib import Path
os.umask(0o077)
path = Path('/output/password')
with path.open('x', encoding='utf8') as output:
    output.write(secrets.token_urlsafe(32))
'''

if __name__ == '__main__':
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(DIRECTORY.iterdir()):
        raise SystemExit('PostgreSQL secret directory is not empty; refusing to replace credentials')
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '70:70', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('PostgreSQL credential generated locally.')
