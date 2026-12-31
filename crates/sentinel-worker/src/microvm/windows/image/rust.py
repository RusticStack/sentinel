# A copy of Rust's own server with what one version for Windows needs, each file checked against the published sum:
# rust.py VERSION DIRECTORY
import hashlib
import pathlib
import subprocess
import sys
import tomllib

SERVER = "https://static.rust-lang.org"
TRIPLE = "x86_64-pc-windows-msvc"
version, root = sys.argv[1], pathlib.Path(sys.argv[2])


def get(path):
    return subprocess.run(["curl", "-sSfL", "--connect-timeout", "30", "--speed-limit", "10000", "--speed-time", "60", "--retry", "5", f"{SERVER}/{path}"], check=True, stdout=subprocess.PIPE).stdout


def keep(path, wanted, to=None):
    at = root / (to or path)
    if not at.exists() or hashlib.sha256(at.read_bytes()).hexdigest() != wanted:
        data = get(path)
        if hashlib.sha256(data).hexdigest() != wanted:
            sys.exit(f"{path} is not the file that was published")
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_bytes(data)
    return at


manifest = f"dist/channel-rust-{version}.toml"
published = get(f"{manifest}.sha256")
text = keep(manifest, published.decode().split()[0])
(root / f"{manifest}.sha256").write_bytes(published)
packages = tomllib.loads(text.read_text())["pkg"]
for name in "rustc", "cargo", "rust-std":
    package = packages[name]["target"][TRIPLE]
    keep(package["xz_url"].removeprefix(f"{SERVER}/"), package["xz_hash"])
rustup = tomllib.loads(get("rustup/release-stable.toml").decode())["version"]
program = f"rustup/archive/{rustup}/{TRIPLE}/rustup-init.exe"
keep(program, get(f"{program}.sha256").decode().split()[0], "rustup-init.exe")
