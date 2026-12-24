"""Generate a database initialization password once, without replacing it."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from offline import run_offline  # noqa: E402

DIRECTORY = Path(__file__).resolve().parent / "secrets"
SOURCE = r"""
import os, secrets
from pathlib import Path
os.umask(0o077)
path = Path('/output/password')
with path.open('x', encoding='utf8') as output:
    output.write(secrets.token_urlsafe(32))
"""

if __name__ == "__main__":
    DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(DIRECTORY.iterdir()):
        raise SystemExit("PostgreSQL secret directory is not empty; refusing to replace credentials")
    run_offline(SOURCE, DIRECTORY, "70:70")
    print("PostgreSQL credential generated locally.")
