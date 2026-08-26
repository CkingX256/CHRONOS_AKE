"""Small deterministic-CBOR codec for the protocol's closed data model.

The encoder follows RFC 8949 deterministic ordering for maps. Protocol signed
bodies use arrays, but map support is retained for local envelopes and tests.
Indefinite lengths and floating-point values are intentionally unsupported.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any


class CBORError(ValueError):
    pass


def _head(major: int, value: int) -> bytes:
    if value < 0:
        raise CBORError("negative CBOR length")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    if value <= 0xFFFFFFFFFFFFFFFF:
        return bytes([prefix | 27]) + value.to_bytes(8, "big")
    raise CBORError("integer too large")


def dumps(value: Any) -> bytes:
    if is_dataclass(value):
        value = asdict(value)
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _head(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(dumps(item) for item in value)
    if isinstance(value, dict):
        encoded = [(dumps(key), dumps(item)) for key, item in value.items()]
        encoded.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return _head(5, len(encoded)) + b"".join(k + v for k, v in encoded)
    raise CBORError(f"unsupported CBOR type: {type(value)!r}")


def _length(data: bytes, offset: int, additional: int) -> tuple[int, int]:
    if additional < 24:
        return additional, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    size = sizes.get(additional)
    if size is None or offset + size > len(data):
        raise CBORError("invalid or truncated CBOR length")
    return int.from_bytes(data[offset : offset + size], "big"), offset + size


def _loads(data: bytes, offset: int) -> tuple[Any, int]:
    if offset >= len(data):
        raise CBORError("truncated CBOR")
    initial = data[offset]
    offset += 1
    major, additional = initial >> 5, initial & 31
    if major in (0, 1):
        value, offset = _length(data, offset, additional)
        return (value if major == 0 else -1 - value), offset
    if major in (2, 3):
        length, offset = _length(data, offset, additional)
        end = offset + length
        if end > len(data):
            raise CBORError("truncated CBOR string")
        raw = data[offset:end]
        return (raw if major == 2 else raw.decode("utf-8")), end
    if major == 4:
        length, offset = _length(data, offset, additional)
        items = []
        for _ in range(length):
            item, offset = _loads(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        length, offset = _length(data, offset, additional)
        result = {}
        for _ in range(length):
            key, offset = _loads(data, offset)
            value, offset = _loads(data, offset)
            result[key] = value
        return result, offset
    if major == 7 and additional in (20, 21, 22):
        return {20: False, 21: True, 22: None}[additional], offset
    raise CBORError("unsupported CBOR item")


def loads(data: bytes) -> Any:
    value, offset = _loads(bytes(data), 0)
    if offset != len(data):
        raise CBORError("trailing CBOR bytes")
    return value
