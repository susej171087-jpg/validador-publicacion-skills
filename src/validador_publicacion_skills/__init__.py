"""Validación local para manifiestos de publicación."""

from .scanner import Finding, scan_document

__all__ = ["Finding", "scan_document"]
