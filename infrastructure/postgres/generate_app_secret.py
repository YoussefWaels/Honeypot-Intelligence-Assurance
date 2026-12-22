"""Generate the separate application password once without replacing existing secrets."""
from pathlib import Path
import subprocess

DIRECTORY = Path(__file__).resolve().parent / 'secrets'
IMAGE = 'cowrie/cowrie:3.1.12@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284'
SOURCE = "import os,secrets; os.umask(0o027); open('/output/app-password','x').write(secrets.token_urlsafe(32))"
if __name__ == '__main__':
    if not (DIRECTORY / 'password').is_file():
        raise SystemExit('Initialize the PostgreSQL administrative secret first')
    if (DIRECTORY / 'app-password').exists():
        raise SystemExit('Application credential already exists; refusing to replace it')
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '70:70', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('PostgreSQL application credential generated locally.')
