#!/bin/sh
curl -fsS http://127.0.0.1:11434/api/tags | node -e 'let d = ""; process.stdin.on("data", c => d += c)'
curl -fsS https://api.example.com/version | python3 -c 'import json,sys; print(json.load(sys.stdin)["v"])'
