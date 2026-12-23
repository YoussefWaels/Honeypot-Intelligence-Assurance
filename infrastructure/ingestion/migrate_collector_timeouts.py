"""Create separate collector output files with longer timeouts and unlimited retries, retaining existing credentials."""
import subprocess
from generate_secrets import DIRECTORY, IMAGE

SOURCE = r'''
import os, re
from pathlib import Path
os.umask(0o027)
directory = Path('/output')
for source_name, target_name in [('http-output.conf', 'http-output-v4.conf'),
                                 ('opencanary-http-output.conf', 'opencanary-http-output-v4.conf')]:
    source, target = directory / source_name, directory / target_name
    if not source.exists():
        if source_name.startswith('opencanary-'):
            continue
        raise SystemExit('Existing Cowrie output configuration is missing')
    original = source.read_text(encoding='utf8')
    updated, count = re.subn(r'(?m)^([ \t]*HTTP\.Response_Timeout[ \t]+)(?:4s|75s)([ \t]*)$',
                             r'\g<1>75s\2', original)
    if count != 1:
        raise SystemExit('Existing output timeout is unexpected; no credential was replaced')
    # Ten retries end after about 30 seconds and the events are then lost.
    updated, count = re.subn(r'(?m)^([ \t]*Retry_Limit[ \t]+)(?:10|no_limits)([ \t]*)$',
                             r'\g<1>no_limits\2', updated)
    if count != 1:
        raise SystemExit('Existing retry limit is unexpected; no credential was replaced')
    if target.exists():
        if target.read_text(encoding='utf8') != updated:
            raise SystemExit('Existing migrated output differs; refusing to overwrite it')
        continue
    with target.open('x', encoding='utf8') as file:
        file.write(updated)
'''
if __name__ == '__main__':
    if not DIRECTORY.is_dir():
        raise SystemExit('Generate the existing ingestion credentials first')
    subprocess.run(['docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
                    '--user', '999:999', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                    '--memory', '128m', '--memory-swap', '128m', '--cpus', '0.25',
                    '--tmpfs', '/cowrie/cowrie-git/etc:ro,size=1m', '--tmpfs', '/cowrie/cowrie-git/var:ro,size=1m',
                    '--mount', f'type=bind,source={DIRECTORY},target=/output', '--entrypoint', '/cowrie/cowrie-env/bin/python3',
                    IMAGE, '-'], input=SOURCE.encode(), check=True)
    print('Separate collector configurations with a 75-second timeout and unlimited retries are ready; existing credential files were retained.')
