"""Generate the separate application password once without replacing existing secrets."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from offline import run_offline  # noqa: E402

DIRECTORY = Path(__file__).resolve().parent / "secrets"
SOURCE = "import os,secrets; os.umask(0o027); open('/output/app-password','x').write(secrets.token_urlsafe(32))"
if __name__ == "__main__":
    if not (DIRECTORY / "password").is_file():
        raise SystemExit("Initialize the PostgreSQL administrative secret first")
    if (DIRECTORY / "app-password").exists():
        raise SystemExit("Application credential already exists; refusing to replace it")
    run_offline(SOURCE, DIRECTORY, "70:70")
    print("PostgreSQL application credential generated locally.")
