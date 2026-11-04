"""Mechanical checks of changed files and every production archive entry."""
import hashlib
import json
from pathlib import Path
import re
import tarfile

rules = {
    'private-key': re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
    'github-token': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'),
    'aws-access-key': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'openai-token': re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b'),
    'slack-token': re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{20,}\b'),
    'credential-assignment': re.compile(r'''(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|aws_secret_access_key)["']?\s*[:=]\s*["'][^\s"']{12,}["']''', re.I),
}
paths = set(Path('artifacts/v3/changed-files.txt').read_text().splitlines())
paths.update(str(p) for p in Path('artifacts/v3').rglob('*') if p.is_file())
paths.add('eslint.config.mjs')
findings = []
for path in sorted(paths):
    if not Path(path).is_file():
        continue
    content = Path(path).read_text(errors='replace')
    findings.extend({'path': path, 'rule': name} for name, pattern in rules.items() if pattern.search(content))

archive = Path('artifacts/agent-witness-protocol-0.3.0.tgz')
package_findings = []
with tarfile.open(archive, 'r:gz') as tar:
    members = [entry for entry in tar.getmembers() if entry.isfile()]
    for entry in members:
        content = tar.extractfile(entry).read().decode('utf-8', errors='replace')
        package_findings.extend({'path': entry.name, 'rule': name} for name, pattern in rules.items() if pattern.search(content))

report = {
    'scanner': 'Six focused mechanical patterns in artifacts/v3/check-handoff.py; not a full credential detector',
    'changedFiles': {'paths': sorted(paths), 'count': len(paths), 'findings': findings},
    'package': {'sha256': hashlib.sha256(archive.read_bytes()).hexdigest(), 'entries': len(members), 'findings': package_findings},
    'gitDiffCheck': Path('artifacts/v3/diff-check.exit').read_text().strip(),
}
Path('artifacts/v3/security-checks.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps({'changedFiles': len(paths), 'changedFileFindings': len(findings), 'packageEntries': len(members), 'packageFindings': len(package_findings)}))
assert not findings and not package_findings and report['gitDiffCheck'] == '0'
