"""Minimal zero-dependency Android Binary XML (AXML) decoder using stdlib struct."""
from __future__ import annotations

import struct
from xml.sax.saxutils import escape, quoteattr

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

MAX_STRINGS = 100_000
MAX_ATTRS = 256
UTF8_FLAG = 1 << 8


def is_binary_axml(data: bytes) -> bool:
    """Return True if data begins with the Android binary XML (AXML) header."""
    if len(data) < 8:
        return False
    chunk_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    return chunk_type == RES_XML_TYPE and header_size == 8 and 8 <= file_size <= len(data)


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        return 0, offset
    b = data[offset]
    if b & 0x80:
        if offset + 1 >= len(data):
            return 0, len(data)
        return ((b & 0x7F) << 8) | data[offset + 1], offset + 2
    return b, offset + 1


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        return 0, len(data)
    u16 = struct.unpack_from("<H", data, offset)[0]
    if u16 & 0x8000:
        if offset + 4 > len(data):
            return 0, len(data)
        low = struct.unpack_from("<H", data, offset + 2)[0]
        return ((u16 & 0x7FFF) << 16) | low, offset + 4
    return u16, offset + 2


def _parse_string_pool(data: bytes, chunk_offset: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or chunk_offset + chunk_size > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_offset + 8
    )
    if string_count > MAX_STRINGS:
        return []
    offsets_pos = chunk_offset + 28
    offsets_end = offsets_pos + string_count * 4
    if offsets_end > chunk_offset + chunk_size:
        return []

    is_utf8 = bool(flags & UTF8_FLAG)
    pool_base = chunk_offset + strings_start
    chunk_end = chunk_offset + chunk_size
    strings: list[str] = []

    for i in range(string_count):
        rel_off = struct.unpack_from("<I", data, offsets_pos + i * 4)[0]
        pos = pool_base + rel_off
        if pos >= chunk_end:
            strings.append("")
            continue
        if is_utf8:
            # AXML UTF-8 stores char length then byte length
            _, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            end = min(pos + byte_len, chunk_end)
            strings.append(data[pos:end].decode("utf-8", errors="ignore"))
        else:
            char_len, pos = _read_utf16_len(data, pos)
            end = min(pos + char_len * 2, chunk_end)
            strings.append(data[pos:end].decode("utf-16le", errors="ignore"))

    return strings


def _get_str(pool: list[str], idx: int) -> str:
    if 0 <= idx < len(pool):
        return pool[idx]
    return ""


def _format_attr_value(pool: list[str], raw_value_idx: int, data_type: int, data_val: int) -> str:
    if raw_value_idx != 0xFFFFFFFF and 0 <= raw_value_idx < len(pool):
        return pool[raw_value_idx]
    if data_type == TYPE_STRING:
        return _get_str(pool, data_val)
    if data_type == TYPE_INT_BOOLEAN:
        return "true" if data_val != 0 else "false"
    if data_type == TYPE_INT_HEX:
        return f"0x{data_val:x}"
    if data_type == TYPE_INT_DEC:
        return str(data_val)
    return str(data_val)


def decode_axml(data: bytes) -> str | None:
    """Decode Android binary XML (AXML) bytes into readable XML text, or None if invalid."""
    if not is_binary_axml(data):
        return None

    _, _, file_size = struct.unpack_from("<HHI", data, 0)
    pos = 8
    pool: list[str] = []
    lines: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    depth = 0

    while pos + 8 <= file_size:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > file_size:
            break

        if chunk_type == RES_STRING_POOL_TYPE:
            pool = _parse_string_pool(data, pos, chunk_size)

        elif chunk_type == RES_XML_START_ELEMENT_TYPE and pos + 36 <= pos + chunk_size:
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", data, pos + 16
            )
            tag_name = _get_str(pool, name_idx) or "element"
            attr_base = pos + 16 + attr_start
            attrs: list[str] = []
            safe_size = max(attr_size, 20)
            for i in range(min(attr_count, MAX_ATTRS)):
                a_pos = attr_base + i * safe_size
                if a_pos + 20 > pos + chunk_size:
                    break
                a_ns, a_name, a_raw, _size, _res0, a_type, a_data = struct.unpack_from(
                    "<IIIHBBI", data, a_pos
                )
                attr_name = _get_str(pool, a_name)
                if not attr_name:
                    continue
                ns_str = _get_str(pool, a_ns)
                if "schemas.android.com/apk/res/android" in ns_str:
                    attr_name = f"android:{attr_name}"
                val = _format_attr_value(pool, a_raw, a_type, a_data)
                attrs.append(f"{escape(attr_name)}={quoteattr(val)}")

            indent = "  " * depth
            if attrs:
                lines.append(f"{indent}<{escape(tag_name)} {' '.join(attrs)}>")
            else:
                lines.append(f"{indent}<{escape(tag_name)}>")
            depth = min(depth + 1, 64)

        elif chunk_type == RES_XML_END_ELEMENT_TYPE and pos + 24 <= pos + chunk_size:
            _ns_idx, name_idx = struct.unpack_from("<II", data, pos + 16)
            tag_name = _get_str(pool, name_idx) or "element"
            depth = max(depth - 1, 0)
            lines.append(f"{'  ' * depth}</{escape(tag_name)}>")

        pos += chunk_size

    return "\n".join(lines) + "\n" if len(lines) > 1 else None
