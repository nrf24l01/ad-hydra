"""Enforce repository dependency directions using Cargo's actual manifests."""
import json
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[1]
metadata = json.loads(subprocess.check_output(['cargo', 'metadata', '--no-deps', '--format-version', '1'], cwd=root))
allowed = {
    'hydra-domain': set(),
    'hydra-rewrite': {'hydra-domain'},
    'hydra-compression': set(),
    'hydra-wire': {'hydra-domain'},
    'hydra-filter-engine': {'hydra-domain'},
    'hydra-protocol-sdk': set(),
    'hydra-protocol-runtime': {'hydra-domain', 'hydra-protocol-sdk'},
    # Kernel/userspace ABI: no application, Tokio, HTTP or DB dependencies (enforced below).
    'hydra-ebpf-common': set(),
    # Shared bounded durable capture spool. Depends only on the wire contract and serialization.
    'hydra-capture': {'hydra-wire'},
    # Shared bounded sandboxed checker subprocess pool: a Proxy-side capability,
    # no data-plane state, no networking, no storage.
    'hydra-request-checkers': set(),
    'hydra-core': {'hydra-rewrite', 'hydra-compression', 'hydra-domain', 'hydra-wire', 'hydra-filter-engine'},
    'hydra-proxy': {'hydra-rewrite', 'hydra-compression', 'hydra-domain', 'hydra-wire', 'hydra-filter-engine', 'hydra-protocol-runtime', 'hydra-protocol-sdk', 'hydra-capture', 'hydra-request-checkers'},
    # Guard shares domain/wire/ABI/capture with Proxy but never imports Proxy or Core.
    'hydra-guard': {'hydra-compression', 'hydra-domain', 'hydra-wire', 'hydra-filter-engine', 'hydra-ebpf-common', 'hydra-capture', 'hydra-request-checkers'},
}
for package in metadata['packages']:
    name = package['name']
    assert name in allowed, f'unreviewed workspace package: {name}'
    for dep in package['dependencies']:
        target = dep['name']
        if dep['kind'] == 'dev':
            continue
        if target.startswith('hydra-'):
            assert target in allowed[name], (name, target)
        if name == 'hydra-proxy':
            assert not any(word in target for word in ['sql', 'jwt', 'argon', 'axum', 'utoipa']), (name, target)
        if name == 'hydra-compression':
            assert target in {'anyhow', 'flate2', 'zstd'}, (name, target)
        if name == 'hydra-domain':
            assert target in {'serde'}, (name, target)
        # The kernel ABI crate must stay dependency-free: no Tokio/HTTP/DB/UI/serde.
        if name == 'hydra-ebpf-common':
            assert target in set(), (name, target)
        # Guard never reaches Core persistence/auth or the Proxy crate.
        if name == 'hydra-guard':
            assert not any(word in target for word in ['sql', 'jwt', 'argon', 'axum', 'utoipa']), (name, target)
            assert target not in {'hydra-core', 'hydra-proxy'}, (name, target)
        # hydra-capture is a bounded local log: no networking, database, UI or app dependencies.
        if name == 'hydra-capture':
            assert not any(word in target for word in ['axum', 'tonic', 'utoipa', 'sql', 'jwt', 'argon']), (name, target)
            assert target not in {'hydra-core', 'hydra-proxy', 'hydra-guard'}, (name, target)

# Both canonical protobuf packages exist at their repository-relative paths and nowhere else.
assert list(root.glob('**/proxy.proto')) == [root / 'contracts/hydra/proxy/v1/proxy.proto']
assert list(root.glob('**/guard.proto')) == [root / 'contracts/hydra/guard/v1/guard.proto']
assert not list((root / 'apps').glob('**/*.proto'))
print('Workspace dependency boundaries and canonical protobuf: OK')
