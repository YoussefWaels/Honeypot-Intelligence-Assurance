"""Extend existing laboratory credentials without replacing Cowrie or TLS files."""

from generate_secrets import DIRECTORY, OUTPUT_TEMPLATE
from offline import run_offline


SOURCE = (
    "template = "
    + repr(OUTPUT_TEMPLATE.read_text(encoding="utf-8"))
    + "\n"
    + r"""
import hashlib, json, os, secrets
from pathlib import Path
os.umask(0o027)
directory = Path('/output')
existing = json.loads((directory / 'sources.json').read_text())
if not isinstance(existing, list) or any(x.get('id') == 'opencanary-lab' for x in existing):
    raise SystemExit('Existing source registry is incompatible with this extension')
credential = directory / 'opencanary-http-output.conf'
registry = directory / 'sources-dual.json'
if credential.exists():
    lines = credential.read_text().splitlines()
    matches = [line.split(None, 1)[1] for line in lines if line.strip().startswith('HTTP_Passwd ')]
    if len(matches) != 1:
        raise SystemExit('Existing OpenCanary credential file is invalid')
    token = matches[0]
    expected_output = template.replace('cowrie.raw', 'opencanary.raw').replace('cowrie-lab', 'opencanary-lab').replace('@TOKEN@', token)
    # Older installations retain their original output file with a 4-second timeout and
    # ten retries. The separate migration creates a new file without replacing it.
    current = credential.read_text().replace('HTTP.Response_Timeout     4s', 'HTTP.Response_Timeout     75s')
    current = current.replace('Retry_Limit               10', 'Retry_Limit               no_limits')
    if current != expected_output:
        raise SystemExit('Existing OpenCanary output configuration is incompatible')
else:
    token = secrets.token_urlsafe(32)
    content = template.replace('cowrie.raw', 'opencanary.raw').replace('cowrie-lab', 'opencanary-lab').replace('@TOKEN@', token)
    temporary = directory / 'opencanary-http-output.conf.tmp'
    with temporary.open('x') as file:
        file.write(content)
    os.replace(temporary, credential)
expected = existing + [{'id': 'opencanary-lab', 'type': 'opencanary', 'tokenSha256': hashlib.sha256(token.encode()).hexdigest()}]
if registry.exists():
    # Honeypots that were added on the website come after these.
    if json.loads(registry.read_text())[:len(expected)] != expected:
        raise SystemExit('Existing dual source registry does not match credentials')
else:
    temporary = directory / 'sources-dual.json.tmp'
    with temporary.open('x') as file:
        json.dump(expected, file)
    os.replace(temporary, registry)
"""
)


if __name__ == "__main__":
    if not (DIRECTORY / "sources.json").is_file():
        raise SystemExit("Generate the existing Cowrie laboratory credentials first.")
    run_offline(SOURCE, DIRECTORY)
    print("Separate OpenCanary collector credentials and dual-source registry are ready.")
