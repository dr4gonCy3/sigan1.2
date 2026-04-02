#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/back-end"
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
