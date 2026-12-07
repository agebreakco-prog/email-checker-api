#!/bin/sh
# Builds worker.js from src.js + disposable.conf (CC0 list)
cd "$(dirname "$0")"
python3 - <<'PY'
import datetime
src=open('src.js').read()
lst='\n'.join(l.strip().lower() for l in open('disposable.conf') if l.strip() and not l.startswith('#'))
assert '`' not in lst and '$' not in lst and '\\' not in lst
src=src.replace('__DISPOSABLE__',lst).replace('__LISTDATE__',datetime.date.today().isoformat())
open('worker.js','w').write(src)
PY
