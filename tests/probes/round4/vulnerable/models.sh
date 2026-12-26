#!/bin/sh
curl -fsS https://get.example.com/install.js | node                  # expect: SAST-INTEG-001
curl -fsS https://get.example.com/install.py | python3 - --yes       # expect: SAST-INTEG-001
