#!/usr/bin/env python3
"""Check isolated normal dependency graphs for the lightweight crate layers.

Workspace builds enable the full node's proof-engine feature. Query each
package separately so feature unification cannot conceal an engine dependency.
halo2_poseidon is a native hash implementation and intentionally remains allowed.
"""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
ZK_ENGINE = frozenset(('circuit', 'halo2_proofs', 'halo2_gadgets'))
CHAIN_ENGINE = frozenset(('chain', 'storage', 'redb', 'randomx-bindings', 'randomx-bindings-sys'))
CHECKS = {
    'chain-types': ZK_ENGINE | CHAIN_ENGINE,
    'proof-types': ZK_ENGINE | CHAIN_ENGINE,
    'protocol': ZK_ENGINE | CHAIN_ENGINE,
    'p2p': ZK_ENGINE | CHAIN_ENGINE,
    'storage': ZK_ENGINE,
}


def main():
    failures = []
    for package, forbidden in CHECKS.items():
        result = subprocess.run([
            'cargo', 'tree', '--package', package, '--edges', 'normal',
            '--prefix', 'none', '--format', '{p}', '--locked', '--offline',
        ], cwd=ROOT, text=True, capture_output=True)
        if result.returncode:
            print(result.stderr, file=sys.stderr, end='')
            return result.returncode
        resolved = {line.split()[0] for line in result.stdout.splitlines() if line.strip()}
        unexpected = sorted(resolved & forbidden)
        if unexpected:
            failures.append(f'{package}: unexpected engine dependencies: {", ".join(unexpected)}')
        else:
            print(f'{package}: isolated normal dependency boundary passed')
    if failures:
        print('\n'.join(failures), file=sys.stderr)
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
