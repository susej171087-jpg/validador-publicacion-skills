"""Interfaz de línea de comandos del validador."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .scanner import DEFAULT_POLICY, scan_document


def _read_json(path: Path) -> object:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _policy(path: Path | None) -> dict[str, list[str]]:
    if path is None:
        return DEFAULT_POLICY
    loaded = _read_json(path)
    if not isinstance(loaded, dict):
        raise ValueError("La política debe ser un objeto JSON.")
    return {**DEFAULT_POLICY, **loaded}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Revisa un manifiesto JSON antes de publicarlo.")
    parser.add_argument("manifest", type=Path, help="Archivo JSON por validar")
    parser.add_argument("--policy", type=Path, help="Política JSON adicional")
    parser.add_argument("--fail-on-findings", action="store_true", help="Devuelve 2 si se detecta un hallazgo")
    args = parser.parse_args(argv)

    try:
        findings = scan_document(_read_json(args.manifest), _policy(args.policy))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))

    report = {"manifest": str(args.manifest), "findings": [finding.to_dict() for finding in findings]}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 2 if findings and args.fail_on_findings else 0
