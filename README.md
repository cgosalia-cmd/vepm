# vepm

HashiCorp Vault Enterprise Posture Management.

## Layout

```text
vepm/
  extraction/   # Vault API collection (policies, auth, mounts)
  graph/        # Posture entity/relationship model
  query/        # Graph lookups and reachability
  risk/         # Heuristic risk findings
  cli/          # Command-line entrypoint
tests/
```

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## CLI

```bash
vepm version
vepm analyze --format json
```

## Tests

```bash
pytest
```
