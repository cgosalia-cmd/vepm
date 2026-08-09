# vepm

CLI tool that analyzes HashiCorp Vault access policies for security risks.

Requires **Python 3.11+**.

## Layout

```text
vepm/
  extraction/   # Collect Vault policies and related config
  graph/        # Posture entity/relationship model
  query/        # Graph lookups and reachability
  risk/         # Security risk findings
  cli/          # Command-line entrypoint
tests/
```

## Setup

```bash
python3.11 -m venv .venv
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
