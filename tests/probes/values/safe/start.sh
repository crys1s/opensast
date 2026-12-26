#!/bin/sh
command -v uv >/dev/null 2>&1 || die "uv not found.
  Install it with:  curl -LsSf https://astral.example/uv/install.sh | sh
  then run this again"
