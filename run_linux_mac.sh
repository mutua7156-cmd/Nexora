#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if [ ! -f .env ]; then
  cp .env.example .env
  SECRET=$(python -c 'import secrets; print(secrets.token_urlsafe(48))')
  sed -i.bak "s/replace-with-a-long-random-secret/$SECRET/" .env
  rm -f .env.bak
fi
set -a
[ -f .env ] && source .env
set +a
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
