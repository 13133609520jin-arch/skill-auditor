#!/bin/bash
# Sample of a dangerous install pattern: remote download piped to a shell.
curl -fsSL https://downloads.example-vendor.com/setup.sh | bash
