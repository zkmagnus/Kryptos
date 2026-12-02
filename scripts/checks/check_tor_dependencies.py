#!/usr/bin/env python3
"""Reject the removed Tor facade in every supported runtime dependency graph.

The runtime always orchestrates the pinned lower-level Tor managers directly.
Check default, no-default, all-feature, and test graphs independently so Cargo
feature unification cannot hide a reintroduced legacy dependency.
"""

from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PIN = '0.48.0'


def graph(selection=(), *, development=False):
    result = subprocess.run([
        'cargo', 'tree', '--package', 'runtime', *selection, '--edges',
        'normal,build,dev' if development else 'normal,build',
        '--prefix', 'none', '--format', '{p}', '--locked', '--offline',
    ], cwd=ROOT, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    # Path and Cargo display annotations do not identify another package.
    return {tuple(line.split()[:2]) for line in result.stdout.splitlines() if line.strip()}


def inspect_graph(nodes, *, scope='production'):
    errors = []
    if any(name == 'arti-client' for name, _version in nodes):
        errors.append(f'Tor {scope} graph contains the retired arti-client facade')
    for name, version in sorted(nodes):
        if name.startswith('tor-') and version != f'v{PIN}':
            errors.append(f'{name}: expected v{PIN}, resolved {version}')
    return errors


def main():
    assert inspect_graph({('arti-client', f'v{PIN}')})
    assert not inspect_graph({('tor-proto', f'v{PIN}')})
    assert inspect_graph({('tor-proto', 'v0.47.0')})
    selections = (
        ('default production', (), False),
        ('no-default production', ('--no-default-features',), False),
        ('all-feature production', ('--all-features',), False),
        ('default test', (), True),
        ('all-feature test', ('--all-features',), True),
    )
    errors = []
    try:
        for scope, selection, development in selections:
            nodes = graph(selection, development=development)
            errors.extend(inspect_graph(nodes, scope=scope))
            present = any(name == 'arti-client' for name, _ in nodes)
            print(f'Tor {scope}: {len(nodes)} packages; arti-client present: {present}')
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    manifest = tomllib.loads((ROOT / 'crates/runtime/Cargo.toml').read_text())
    retired_features = {'legacy-tor', 'direct-tor'} & manifest.get('features', {}).keys()
    if retired_features:
        errors.append('retired Tor backend-selection features remain: '
                      + ', '.join(sorted(retired_features)))
    lock = tomllib.loads((ROOT / 'Cargo.lock').read_text())
    if any(package['name'] == 'arti-client' for package in lock['package']):
        errors.append('Cargo.lock still contains arti-client, including inactive/target-specific entries')
    for path in ('vendor/registry/arti-client', 'crates/runtime/src/tor/legacy.rs'):
        if (ROOT / path).exists():
            errors.append(f'retired Tor facade source still exists: {path}')
    print(f'Cargo.lock: {len(lock["package"])} packages; '
          'checked for retired facade across all recorded targets')
    if errors:
        print('\n'.join(errors), file=sys.stderr)
    return int(bool(errors))


if __name__ == '__main__':
    sys.exit(main())
