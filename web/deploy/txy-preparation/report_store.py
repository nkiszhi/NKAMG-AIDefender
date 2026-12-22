"""Read SHA256 report groups from the filesystem catalog without a database."""
import hashlib
import json
from pathlib import Path
import re

CATALOG = Path('/srv/aidefender/reports/report_catalog.json')
SUFFIXES = {'file': '.json', 'behavior': '_behaviour_summary.json', 'mitre': '_behaviour_mitre_trees.json'}


def load_catalog(path=CATALOG):
    catalog = json.loads(path.read_text(encoding='utf-8'))
    root = Path(catalog['reports_root']).resolve(strict=True)
    groups = {}
    for row in catalog['reports']:
        sha, kind = row['sha256'], row['report_type']
        if not re.fullmatch('[0-9a-f]{64}', sha) or kind not in SUFFIXES:
            raise ValueError('Invalid report identity')
        if row['relative_path'] != sha + SUFFIXES[kind]:
            raise ValueError('Invalid report path')
        group = groups.setdefault(sha, {})
        if kind in group:
            raise ValueError('Duplicate report')
        group[kind] = row
    return root, groups


def read_report(root, sha, row):
    path = (root / row['relative_path']).resolve(strict=True)
    if path.parent != root or not row['present']:
        raise ValueError('Unavailable report')
    if path.stat().st_size != row['file_size'] or row['file_size'] > 8 * 1024 * 1024:
        raise ValueError('Report size mismatch')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != row['report_file_sha256']:
        raise ValueError('Report checksum mismatch')
    payload = json.loads(raw)
    internal_sha = payload.get('data', {}).get('attributes', {}).get('sha256')
    if row['report_type'] == 'file' and internal_sha != sha:
        raise ValueError('Sample identity mismatch')
    if internal_sha and internal_sha != sha:
        raise ValueError('Sample identity mismatch')
    return payload


if __name__ == '__main__':
    root, groups = load_catalog()
    count = 0
    for sha, reports in groups.items():
        for report in reports.values():
            read_report(root, sha, report)
            count += 1
    print(json.dumps({'samples': len(groups), 'verified_reports': count, 'storage': 'JSON'}))
