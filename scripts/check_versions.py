"""Check package versions and an optional release tag before publication."""
import argparse
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--tag')
args = parser.parse_args()
rust = tomllib.loads((root / 'Cargo.toml').read_text())['package']['version']
python = tomllib.loads((root / 'pyproject.toml').read_text())['project']['version']
if rust != python:
    raise SystemExit(f'Package versions disagree: Rust {rust}, Python {python}')
if args.tag and args.tag != f'v{rust}':
    raise SystemExit(f'Tag {args.tag} does not match v{rust}')
print(f'Package versions match: {rust}')
