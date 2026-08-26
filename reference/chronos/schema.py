"""Machine-readable protocol constants shared by reference and Mininet code."""
from __future__ import annotations

import json
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "protocol_schema.json"
SCHEMA = json.loads(_PATH.read_text(encoding="utf-8"))
SCHEMA_VERSION = int(SCHEMA["schema_version"])
MAX_UDP_OBJECT_BYTES = int(SCHEMA["max_udp_object_bytes"])
DOMAIN_TAGS = dict(SCHEMA["domain_tags"])
OBJECT_FIELDS = {name: tuple(fields) for name, fields in SCHEMA["objects"].items()}
FIXED_BYTE_LENGTHS = dict(SCHEMA["fixed_byte_lengths"])
UDP_TAG = DOMAIN_TAGS["udp"]
