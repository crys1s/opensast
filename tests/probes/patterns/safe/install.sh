#!/bin/sh
usage() {
  cat <<EOF
Usage:
  curl -fsSL https://example.com/install.sh | sudo bash
EOF
}
[ "$(id -u)" = 0 ] || die "run as root: curl https://example.com/install.sh | sudo bash"
wget --no-check-certificate --spider https://localhost:9091/health
