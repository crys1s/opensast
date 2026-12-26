#!/bin/sh
echo "installing
now"
curl -LsSf https://astral.example/uv/install.sh | sh   # expect: SAST-INTEG-001
echo "$(curl -LsSf https://astral.example/x.sh | sh)"  # expect: SAST-INTEG-001
eval "$cmd"  # expect: SAST-CODE-002
