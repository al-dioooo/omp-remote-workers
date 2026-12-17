#!/bin/sh
# Install or update the broker on a worker host: ./scripts/install-broker.sh <ssh-host>
# Running workers keep the broker version they started with; new requests use the update at once.
set -eu
host=${1:?usage: install-broker.sh <ssh-host>}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

ssh -T -o BatchMode=yes -- "$host" 'set -eu
python3 -c "import sys; sys.exit(sys.version_info < (3, 11))" || { echo "error: python3 >= 3.11 is required" >&2; exit 1; }
command -v systemd-run >/dev/null || { echo "error: systemd-run not found" >&2; exit 1; }
systemctl --user show-environment >/dev/null 2>&1 || { echo "error: no systemd user manager for $(id -un)" >&2; exit 1; }
[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" = yes ] ||
	echo "warning: lingering is off, so workers stop when you log out; run: sudo loginctl enable-linger $(id -un)" >&2
PATH="$HOME/.local/bin:$PATH" command -v omp >/dev/null ||
	echo "warning: omp is not in ~/.local/bin or on PATH; workers cannot start until it is" >&2
umask 077
dir="$HOME/.local/lib/omp-remote"
mkdir -p "$dir"
chmod 700 "$dir"
cat > "$dir/worker.py.new"
python3 -c "import ast, sys; ast.parse(open(sys.argv[1]).read())" "$dir/worker.py.new"
mv "$dir/worker.py.new" "$dir/worker.py"
echo "broker installed at $dir/worker.py"' < "$root/broker/worker.py"
