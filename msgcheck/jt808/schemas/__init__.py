"""Registry of versioned JT/T 808 terminal-platform message decoders."""
from __future__ import annotations

from ._base import Schema, decode_schema, schema

# Populated explicitly from the family modules.  A duplicate
# (version, message_id) is a build/test error, never last-writer-wins.
REGISTRY: dict[tuple[str, int], Schema] = {}


def register_many(items):
    for item in items:
        key = (item.version, item.message_id)
        if key in REGISTRY:
            raise RuntimeError(f"duplicate schema registration {key}")
        REGISTRY[key] = item


def get_schema(version: str, message_id: int):
    return REGISTRY.get((version, message_id))


def coverage_entries():
    return sorted(REGISTRY.values(), key=lambda s: (s.version, s.message_id))


# Explicit family registration.  Add new modules here; family modules only
# export SCHEMAS and never mutate this registry on import.
from . import (  # noqa: E402
    admin as _admin, areas as _areas, control as _control, data as _data,
    location as _location, media as _media, params as _params,
    region_query as _region_query,
)

for _module in (_admin, _areas, _control, _data, _location, _media, _params,
                _region_query):
    register_many(_module.SCHEMAS)
