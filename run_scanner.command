#!/bin/bash
cd "$(dirname "$0")"
if [ -x "/opt/homebrew/bin/python3" ]; then
  exec /opt/homebrew/bin/python3 main.py
else
  exec python3 main.py
fi
