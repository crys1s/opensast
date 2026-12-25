#!/bin/sh
curl -fsSL https://example.com/install.sh | sudo bash # expect: SAST-INTEG-001
echo "$(curl -fsSL https://example.com/version.sh | sh)" # expect: SAST-INTEG-001
curl -k https://example.com/tool -o tool # expect: SAST-CRYPTO-004
