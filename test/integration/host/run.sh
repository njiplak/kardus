#!/bin/sh
# Start the disposable Kardus integration test host and print the environment for
#   go test -tags integration ./test/integration/...
#
# Usage: test/integration/host/run.sh [start|stop]
# ENGINE selects the container engine (default: docker, or podman when docker is missing).
# The host runs --privileged so rootless Podman can run nested; bind it to 127.0.0.1 only.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
name=kardus-test-host
port=${KARDUS_TEST_PORT:-2222}
engine=${ENGINE:-}
if [ -z "$engine" ]; then
	if command -v docker >/dev/null 2>&1; then engine=docker; else engine=podman; fi
fi

if [ "${1:-start}" = "stop" ]; then
	"$engine" rm -f "$name" >/dev/null
	exit 0
fi

work=${KARDUS_TEST_DIR:-"$HOME/.cache/kardus-test-host"}
mkdir -p "$work"
chmod 700 "$work"
if [ ! -f "$work/id_ed25519" ]; then
	ssh-keygen -q -t ed25519 -N '' -C kardus-test -f "$work/id_ed25519"
fi

"$engine" build -t "$name" "$here" >&2
"$engine" rm -f "$name" >/dev/null 2>&1 || true
"$engine" run -d --name "$name" --privileged -p "127.0.0.1:$port:22" "$name" >/dev/null
"$engine" cp "$work/id_ed25519.pub" "$name:/home/kardus/.ssh/authorized_keys"
"$engine" exec "$name" chown kardus:kardus /home/kardus/.ssh/authorized_keys
"$engine" exec "$name" chmod 0600 /home/kardus/.ssh/authorized_keys

cat > "$work/ssh_config" <<EOF
Host $name
  HostName 127.0.0.1
  Port $port
  User kardus
  IdentityFile $work/id_ed25519
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
EOF

i=0
until ssh -F "$work/ssh_config" -o BatchMode=yes "$name" true >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -ge 30 ]; then
		echo "test host did not accept SSH within 30 seconds" >&2
		exit 1
	fi
	sleep 1
done

echo "export KARDUS_TEST_SSH=$name"
echo "export KARDUS_SSH_CONFIG=$work/ssh_config"
