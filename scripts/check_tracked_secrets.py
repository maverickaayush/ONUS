"""Fail on high-confidence credential formats in tracked text files.

This narrow check complements private review and dependency/security scanning.
It does not claim to detect every secret.
"""
import pathlib
import re
import subprocess
import sys

PATTERNS = {
    'private key header': re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    'GitHub classic token': re.compile(rb'ghp_[A-Za-z0-9]{36}'),
    'GitHub fine-grained token': re.compile(rb'github_pat_[A-Za-z0-9_]{40,}'),
    'AWS access key': re.compile(rb'AKIA[0-9A-Z]{16}'),
}

paths = subprocess.check_output(['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z']).split(b'\0')
found = []
for raw_path in paths:
    if not raw_path:
        continue
    path = pathlib.Path(raw_path.decode())
    if not path.is_file() or path.stat().st_size > 2_000_000:
        continue
    data = path.read_bytes()
    if b'\0' in data:
        continue
    for name, pattern in PATTERNS.items():
        if pattern.search(data):
            found.append((str(path), name))
for path, name in found:
    print(f'{path}: possible {name}; review privately', file=sys.stderr)
if found:
    sys.exit(1)
print('No tracked or new project files matched the configured high-confidence patterns.')
