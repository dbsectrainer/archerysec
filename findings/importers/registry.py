"""Explicit importer registry.

Importers are registered by an explicit list in ``findings.importers`` rather
than a filesystem glob so that the supported set is reviewable and stable.
"""

from __future__ import annotations

from findings.importers.base import Importer

_REGISTRY: dict[str, type[Importer]] = {}


def register(importer_cls: type[Importer]) -> type[Importer]:
    if not importer_cls.name:
        raise ValueError("importer name is required")
    if importer_cls.name in _REGISTRY and _REGISTRY[importer_cls.name] is not importer_cls:
        raise ValueError(f"duplicate importer name: {importer_cls.name}")
    _REGISTRY[importer_cls.name] = importer_cls
    return importer_cls


def get_importer(name: str) -> type[Importer]:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise KeyError(
            f"unknown importer {name!r}; available: {', '.join(sorted(_REGISTRY))}"
        ) from exc


def all_importers() -> dict[str, type[Importer]]:
    return dict(_REGISTRY)


def importer_metadata() -> list[dict]:
    return [importer.metadata() for importer in sorted(_REGISTRY.values(), key=lambda i: i.name)]
