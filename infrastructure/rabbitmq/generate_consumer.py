"""Add a dedicated consumer identity without replacing existing credentials."""

from generate_secrets import DIRECTORY
from offline import run_offline

SOURCE = r"""
import base64, hashlib, json, os, secrets
from pathlib import Path
os.umask(0o027)
d = Path('/output')
p = d / 'definitions.json'
x = json.loads(p.read_text())
password_path = d / 'hia-consumer.password'
if password_path.exists() or any(u['name'] == 'hia-consumer' for u in x['users']):
    raise SystemExit('Consumer identity exists or is incomplete; refusing to overwrite')
password = secrets.token_urlsafe(32)
salt = secrets.token_bytes(4)
digest = base64.b64encode(salt + hashlib.sha256(salt + password.encode()).digest()).decode()
x['users'].append({'name':'hia-consumer','password_hash':digest,'hashing_algorithm':'rabbit_password_hashing_sha256','tags':[]})
x['permissions'].append({'user':'hia-consumer','vhost':'hia','configure':'^$','write':'^$','read':r'^hia\.raw\.events$'})
with password_path.open('x') as f: f.write(password)
temporary = d / '.definitions-consumer.tmp'
with temporary.open('x') as f: json.dump(x, f)
os.replace(temporary, p)
"""
if __name__ == "__main__":
    run_offline(SOURCE, DIRECTORY)
    print("Consumer credential prepared. Import definitions into the running broker as documented.")
