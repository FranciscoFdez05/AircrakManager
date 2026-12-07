'''Example plugin (defensive): capture inventory.

This plugin does NOT perform cracking or attacks. It only lists capture
artifacts and computes SHA256 to improve audit traceability.
'''

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path


PLUGIN = {
    'name': 'Capture inventory',
    'description': 'List files and SHA256 (defensive)',
}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def run(context: dict):
    captures_dir = Path(context.get('captures_dir') or 'captures').resolve()
    if not captures_dir.exists():
        print(f'[!] Directory not found: {captures_dir}')
        return

    files = []
    for ext in ('.cap', '.pcap', '.pcapng', '.22000'):
        files.extend(sorted(captures_dir.glob(f'*{ext}')))

    print('\nCapture inventory')
    print('-' * 80)
    print(f'Directory:  {captures_dir}')
    print(f'Timestamp:  {datetime.now().replace(microsecond=0).isoformat()}')

    if not files:
        print('\n[!] No captures found (.cap/.pcapng/.22000).')
        return

    for p in files:
        try:
            digest = _sha256(p)
        except Exception as e:
            print(f'- {p.name}: ERROR computing SHA256 ({e})')
            continue
        try:
            size = p.stat().st_size
        except Exception:
            size = -1
        print(f'- {p.name} ({size} bytes) SHA256={digest}')

