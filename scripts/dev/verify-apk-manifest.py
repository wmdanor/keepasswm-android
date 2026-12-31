#!/usr/bin/env python3
"""Fail-closed binary AndroidManifest.xml security verifier for KeePassWM APK signing.

Parses the compiled Android Binary XML (AXML) directly from an APK archive using
Python stdlib (`zipfile`, `struct`) rather than scraping `aapt2 dump xmltree`
text output (which does not escape newlines in string attributes and indents
elements after `N:` namespace declarations). Before delegating decompression to
`zipfile`, validates the raw ZIP End-of-Central-Directory (EOCD), Central
Directory (CD), and `AndroidManifest.xml` Local File Header (LFH) so Python
and Android's `libziparchive` / `apksigner` agree on the exact same entry.
"""

from __future__ import annotations

import argparse
import os
import stat
import struct
import sys
import tempfile
import warnings
import zipfile
import zlib
from typing import Iterable, Sequence

MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_CD_BYTES = 32 * 1024 * 1024
MAX_DECODED_STRING_BYTES = MAX_MANIFEST_BYTES * 2
ANDROID_NS = "http://schemas.android.com/apk/res/android"
PERMISSION_ELEMENT_NAMES = frozenset(
    ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")
)

# AOSP ResourceTypes.h chunk types
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 1 << 8
NO_INDEX = 0xFFFFFFFF

# AOSP ResourceTypes.h Res_value data types
TYPE_STRING = 0x03
TYPE_INT_BOOLEAN = 0x12

# Android framework attribute resource IDs (android.R.attr)
RES_ID_NAME = 0x01010003
RES_ID_DEBUGGABLE = 0x0101000F
RES_ID_TEST_ONLY = 0x01010272
RES_ID_ALLOW_BACKUP = 0x01010280
RES_ID_FULL_BACKUP_CONTENT = 0x010104EB
RES_ID_DATA_EXTRACTION_RULES = 0x0101063E


class ManifestError(ValueError):
    """Raised when an APK or its binary AndroidManifest.xml violates a security invariant."""


def _parse_string_pool(data: bytes, offset: int, header_size: int, chunk_size: int) -> list[str]:
    if header_size < 28:
        raise ManifestError("malformed string pool header.")
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<5I", data, offset + 8
    )
    if string_count == 0:
        if style_count != 0:
            raise ManifestError("string pool has styles with zero strings.")
        return []

    offsets_end = header_size + string_count * 4
    styles_table_end = offsets_end + style_count * 4
    if styles_table_end > chunk_size:
        raise ManifestError("string pool offset table exceeds chunk bounds.")
    if strings_start < styles_table_end or strings_start >= chunk_size:
        raise ManifestError("invalid string pool stringsStart offset.")

    if style_count > 0:
        if styles_start < strings_start or styles_start > chunk_size:
            raise ManifestError("invalid string pool stylesStart offset.")
        strings_end = offset + styles_start
    else:
        strings_end = offset + chunk_size

    is_utf8 = bool(flags & UTF8_FLAG)
    strings_base = offset + strings_start
    strings: list[str] = []
    decoded_by_off: dict[int, str] = {}
    total_decoded_bytes = 0

    for i in range(string_count):
        (rel_off,) = struct.unpack_from("<I", data, offset + header_size + i * 4)
        cached = decoded_by_off.get(rel_off)
        if cached is not None:
            strings.append(cached)
            continue

        if not is_utf8 and (rel_off & 1) != 0:
            raise ManifestError("odd UTF-16 string pool entry offset.")

        pos = strings_base + rel_off
        if pos >= strings_end:
            raise ManifestError("string pool entry offset out of bounds.")

        if is_utf8:
            # UTF-16 character length (1 or 2 bytes)
            b0 = data[pos]
            pos += 1
            if b0 & 0x80:
                if pos >= strings_end:
                    raise ManifestError("truncated UTF-8 string pool char length.")
                pos += 1
            # UTF-8 byte length (1 or 2 bytes)
            if pos >= strings_end:
                raise ManifestError("truncated UTF-8 string pool byte length.")
            b0 = data[pos]
            pos += 1
            if b0 & 0x80:
                if pos >= strings_end:
                    raise ManifestError("truncated UTF-8 string pool extended byte length.")
                b1 = data[pos]
                pos += 1
                byte_len = ((b0 & 0x7F) << 8) | b1
            else:
                byte_len = b0

            if pos + byte_len + 1 > strings_end:
                raise ManifestError("UTF-8 string pool entry exceeds chunk bounds.")
            if data[pos + byte_len] != 0:
                raise ManifestError("UTF-8 string pool entry missing NUL terminator.")
            total_decoded_bytes += byte_len
            if total_decoded_bytes > MAX_DECODED_STRING_BYTES:
                raise ManifestError("string pool decoded size exceeds safety budget.")
            try:
                text = data[pos : pos + byte_len].decode("utf-8", errors="surrogatepass")
            except UnicodeDecodeError as exc:
                raise ManifestError("invalid UTF-8 bytes in string pool.") from exc
        else:
            if pos + 2 > strings_end:
                raise ManifestError("truncated UTF-16 string pool length.")
            (u16_len,) = struct.unpack_from("<H", data, pos)
            pos += 2
            if u16_len & 0x8000:
                if pos + 2 > strings_end:
                    raise ManifestError("truncated UTF-16 extended string pool length.")
                (low,) = struct.unpack_from("<H", data, pos)
                pos += 2
                u16_len = ((u16_len & 0x7FFF) << 16) | low
            byte_len = u16_len * 2
            if pos + byte_len + 2 > strings_end:
                raise ManifestError("UTF-16 string pool entry exceeds chunk bounds.")
            if data[pos + byte_len : pos + byte_len + 2] != b"\x00\x00":
                raise ManifestError("UTF-16 string pool entry missing NUL terminator.")
            total_decoded_bytes += byte_len
            if total_decoded_bytes > MAX_DECODED_STRING_BYTES:
                raise ManifestError("string pool decoded size exceeds safety budget.")
            text = data[pos : pos + byte_len].decode("utf-16-le", errors="surrogatepass")

        if "\x00" in text:
            raise ManifestError("string pool entry contains embedded NUL.")
        decoded_by_off[rel_off] = text
        strings.append(text)

    return strings


def _is_strict_boolean_false(
    a_res_id: int,
    a_ns: str,
    a_name: str,
    expected_res_id: int,
    expected_name: str,
    v_type: int,
    v_data: int,
) -> bool:
    return (
        a_res_id == expected_res_id
        and a_ns == ANDROID_NS
        and a_name == expected_name
        and v_type == TYPE_INT_BOOLEAN
        and v_data == 0
    )


def verify_manifest_bytes(
    data: bytes, forbidden_permissions: Iterable[str] = ()
) -> None:
    """Validate compiled binary AndroidManifest.xml bytes against security invariants."""
    forbidden = frozenset(forbidden_permissions)

    if len(data) < 8:
        raise ManifestError("AndroidManifest.xml is empty or truncated.")
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("AndroidManifest.xml exceeds maximum allowed size.")

    root_type, root_header, root_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE:
        raise ManifestError("AndroidManifest.xml is not a binary AXML document.")
    if root_header < 8 or root_header > root_size or root_size != len(data):
        raise ManifestError("AndroidManifest.xml has invalid root chunk bounds.")

    string_pool: list[str] | None = None
    resource_map: list[int] | None = None
    seen_xml_node = False

    stack: list[tuple[str, str]] = []
    ns_stack: list[tuple[int, int]] = []
    manifest_count = 0
    app_count = 0

    allow_backup_false = 0
    allow_backup_bad = 0
    debuggable_bad = 0
    test_only_bad = 0
    data_extraction_rules_found = 0
    full_backup_content_bad = 0

    offset = root_header
    while offset < root_size:
        if offset + 8 > root_size:
            raise ManifestError("truncated chunk header in AndroidManifest.xml.")
        ctype, cheader, csize = struct.unpack_from("<HHI", data, offset)
        if cheader < 8 or csize < cheader or offset + csize > root_size:
            raise ManifestError("invalid chunk bounds in AndroidManifest.xml.")

        if ctype == RES_STRING_POOL_TYPE:
            if string_pool is not None or seen_xml_node or resource_map is not None:
                raise ManifestError("unexpected or duplicate string pool chunk.")
            string_pool = _parse_string_pool(data, offset, cheader, csize)

        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            if string_pool is None or seen_xml_node or resource_map is not None:
                raise ManifestError("unexpected or duplicate XML resource map chunk.")
            payload_len = csize - cheader
            if payload_len % 4 != 0:
                raise ManifestError("misaligned XML resource map chunk.")
            res_count = payload_len // 4
            resource_map = list(struct.unpack_from(f"<{res_count}I", data, offset + cheader))

        elif ctype == RES_XML_START_NAMESPACE_TYPE:
            if string_pool is None or cheader < 16 or offset + cheader + 8 > offset + csize:
                raise ManifestError("malformed START_NAMESPACE chunk.")
            p_idx, u_idx = struct.unpack_from("<II", data, offset + cheader)
            if (p_idx != NO_INDEX and p_idx >= len(string_pool)) or (
                u_idx != NO_INDEX and u_idx >= len(string_pool)
            ):
                raise ManifestError("START_NAMESPACE string index out of bounds.")
            seen_xml_node = True
            ns_stack.append((p_idx, u_idx))

        elif ctype == RES_XML_END_NAMESPACE_TYPE:
            if string_pool is None or cheader < 16 or offset + cheader + 8 > offset + csize:
                raise ManifestError("malformed END_NAMESPACE chunk.")
            p_idx, u_idx = struct.unpack_from("<II", data, offset + cheader)
            seen_xml_node = True
            if not ns_stack or ns_stack.pop() != (p_idx, u_idx):
                raise ManifestError("unbalanced END_NAMESPACE chunk.")

        elif ctype == RES_XML_CDATA_TYPE:
            if string_pool is None or cheader < 16 or offset + cheader + 12 > offset + csize:
                raise ManifestError("malformed CDATA chunk.")
            seen_xml_node = True

        elif ctype == RES_XML_START_ELEMENT_TYPE:
            if string_pool is None:
                raise ManifestError("START_ELEMENT encountered before string pool.")
            if cheader < 16:
                raise ManifestError("malformed START_ELEMENT node header.")
            seen_xml_node = True

            ext_off = offset + cheader
            if ext_off + 20 > offset + csize:
                raise ManifestError("truncated START_ELEMENT attribute extension.")

            (
                elem_ns_idx,
                elem_name_idx,
                attr_start,
                attr_size,
                attr_count,
                _id_idx,
                _class_idx,
                _style_idx,
            ) = struct.unpack_from("<IIHHHHHH", data, ext_off)

            if elem_name_idx >= len(string_pool):
                raise ManifestError("element name index out of bounds.")
            if elem_ns_idx != NO_INDEX and elem_ns_idx >= len(string_pool):
                raise ManifestError("element namespace index out of bounds.")

            elem_ns = "" if elem_ns_idx == NO_INDEX else string_pool[elem_ns_idx]
            elem_name = string_pool[elem_name_idx]
            stack.append((elem_ns, elem_name))

            is_root_manifest = len(stack) == 1 and elem_ns == "" and elem_name == "manifest"
            if is_root_manifest:
                manifest_count += 1
            elif len(stack) == 1:
                raise ManifestError("must have <manifest> as the sole root element.")

            if len(stack) == 2 and stack[0] == ("", "manifest") and elem_ns != "":
                if elem_name == "application":
                    raise ManifestError("unexpected namespaced <application> element under <manifest>.")
                if elem_name in PERMISSION_ELEMENT_NAMES:
                    raise ManifestError(
                        f"unexpected namespaced <{elem_name}> element under <manifest>."
                    )

            is_top_application = (
                len(stack) == 2
                and stack[0] == ("", "manifest")
                and elem_ns == ""
                and elem_name == "application"
            )
            if is_top_application:
                app_count += 1

            is_uses_permission = (
                len(stack) == 2
                and stack[0] == ("", "manifest")
                and elem_ns == ""
                and elem_name in PERMISSION_ELEMENT_NAMES
            )

            if attr_count > 0:
                if attr_start < 20 or attr_size < 20:
                    raise ManifestError("malformed attribute table layout in START_ELEMENT.")
                attrs_end = ext_off + attr_start + attr_count * attr_size
                if attrs_end > offset + csize:
                    raise ManifestError("attribute table exceeds START_ELEMENT chunk bounds.")

            res_map = resource_map or []
            check_attr_order = is_root_manifest or is_top_application or is_uses_permission
            prev_res_id = 0
            for a_idx in range(attr_count):
                a_off = ext_off + attr_start + a_idx * attr_size
                a_ns_idx, a_name_idx, a_raw_idx, v_size, _v_res0, v_type, v_data = (
                    struct.unpack_from("<IIIHBBI", data, a_off)
                )
                if v_size < 8:
                    raise ManifestError("malformed typed value size in attribute.")
                if a_name_idx >= len(string_pool):
                    raise ManifestError("attribute name index out of bounds.")
                if a_ns_idx != NO_INDEX and a_ns_idx >= len(string_pool):
                    raise ManifestError("attribute namespace index out of bounds.")
                if a_raw_idx != NO_INDEX and a_raw_idx >= len(string_pool):
                    raise ManifestError("attribute rawValue index out of bounds.")

                a_ns = "" if a_ns_idx == NO_INDEX else string_pool[a_ns_idx]
                a_name = string_pool[a_name_idx]
                a_res_id = res_map[a_name_idx] if a_name_idx < len(res_map) else 0

                if check_attr_order and a_res_id != 0:
                    if a_res_id <= prev_res_id:
                        raise ManifestError(
                            f"<{elem_name}> attribute resource IDs are not strictly ascending "
                            f"(0x{a_res_id:08x} after 0x{prev_res_id:08x})."
                        )
                    prev_res_id = a_res_id

                if is_top_application:
                    if a_res_id == RES_ID_ALLOW_BACKUP or (
                        a_ns == ANDROID_NS and a_name == "allowBackup"
                    ):
                        if _is_strict_boolean_false(
                            a_res_id, a_ns, a_name, RES_ID_ALLOW_BACKUP, "allowBackup", v_type, v_data
                        ):
                            allow_backup_false += 1
                        else:
                            allow_backup_bad += 1

                    if a_res_id == RES_ID_DEBUGGABLE or (
                        a_ns == ANDROID_NS and a_name == "debuggable"
                    ):
                        if not _is_strict_boolean_false(
                            a_res_id, a_ns, a_name, RES_ID_DEBUGGABLE, "debuggable", v_type, v_data
                        ):
                            debuggable_bad += 1

                    if a_res_id == RES_ID_TEST_ONLY or (
                        a_ns == ANDROID_NS and a_name == "testOnly"
                    ):
                        if not _is_strict_boolean_false(
                            a_res_id, a_ns, a_name, RES_ID_TEST_ONLY, "testOnly", v_type, v_data
                        ):
                            test_only_bad += 1

                    if a_res_id == RES_ID_DATA_EXTRACTION_RULES or (
                        a_ns == ANDROID_NS and a_name == "dataExtractionRules"
                    ):
                        data_extraction_rules_found += 1

                    if a_res_id == RES_ID_FULL_BACKUP_CONTENT or (
                        a_ns == ANDROID_NS and a_name == "fullBackupContent"
                    ):
                        if not _is_strict_boolean_false(
                            a_res_id,
                            a_ns,
                            a_name,
                            RES_ID_FULL_BACKUP_CONTENT,
                            "fullBackupContent",
                            v_type,
                            v_data,
                        ):
                            full_backup_content_bad += 1

                if is_uses_permission and forbidden:
                    if a_res_id == RES_ID_NAME or (a_ns == ANDROID_NS and a_name == "name"):
                        if v_type != TYPE_STRING or v_data >= len(string_pool):
                            raise ManifestError(
                                "uses-permission declares a non-string or out-of-bounds android:name value."
                            )
                        perm_name = string_pool[v_data]
                        if a_raw_idx != NO_INDEX and string_pool[a_raw_idx] != perm_name:
                            raise ManifestError(
                                "uses-permission has mismatched rawValue and typed string value."
                            )
                        if perm_name in forbidden:
                            raise ManifestError(
                                f"declares forbidden permission {perm_name}."
                            )

        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if string_pool is None or cheader < 16 or offset + cheader + 8 > offset + csize:
                raise ManifestError("malformed END_ELEMENT chunk.")
            seen_xml_node = True
            end_ns_idx, end_name_idx = struct.unpack_from("<II", data, offset + cheader)
            if end_name_idx >= len(string_pool):
                raise ManifestError("END_ELEMENT name index out of bounds.")
            if end_ns_idx != NO_INDEX and end_ns_idx >= len(string_pool):
                raise ManifestError("END_ELEMENT namespace index out of bounds.")
            end_ns = "" if end_ns_idx == NO_INDEX else string_pool[end_ns_idx]
            end_name = string_pool[end_name_idx]
            if not stack or stack.pop() != (end_ns, end_name):
                raise ManifestError("unbalanced XML element nesting in AndroidManifest.xml.")

        else:
            raise ManifestError(f"unsupported AXML chunk type 0x{ctype:04x}.")

        offset += csize

    if stack or ns_stack:
        raise ManifestError("unclosed XML element or namespace in AndroidManifest.xml.")
    if manifest_count != 1 or app_count != 1:
        raise ManifestError("must contain exactly one <application> element under <manifest>.")
    if debuggable_bad != 0:
        raise ManifestError("sets android:debuggable to a non-false value on <application>.")
    if test_only_bad != 0:
        raise ManifestError("sets android:testOnly to a non-false value on <application>.")
    if data_extraction_rules_found != 0:
        raise ManifestError(
            "declares android:dataExtractionRules on <application> (not yet allowed by this verifier; "
            "on Android 12+, allowBackup=\"false\" stops cloud backup while <device-transfer> rules "
            "in dataExtractionRules control device-to-device transfer; allowing exclude-all rules is a follow-up)."
        )
    if full_backup_content_bad != 0:
        raise ManifestError(
            "sets android:fullBackupContent to a non-false value on <application>."
        )
    if allow_backup_false != 1 or allow_backup_bad != 0:
        raise ManifestError(
            "does not explicitly set android:allowBackup=\"false\" on <application>."
        )


def _reject_zip64_extra(extra: bytes, context: str, *, allow_zero_pad: bool = False) -> None:
    """Reject ZIP64 extra-field records (header ID 0x0001) and malformed TLVs."""
    pos = 0
    total = len(extra)
    while pos < total:
        if allow_zero_pad and all(b == 0 for b in extra[pos:]):
            return
        if pos + 4 > total:
            raise ManifestError(f"malformed ZIP extra field in {context}.")
        header_id, data_size = struct.unpack_from("<HH", extra, pos)
        if header_id == 0x0001:
            raise ManifestError(f"ZIP64 extra field is not allowed in {context}.")
        pos += 4 + data_size
        if pos > total:
            raise ManifestError(f"truncated ZIP extra field in {context}.")


def _validate_zip_layout(raw_fp) -> tuple[int, int, int, int, int]:
    """Validate raw ZIP EOCD, CD, and AndroidManifest.xml LFH before calling zipfile.

    Returns (cd_entries_total, method, comp_size, uncomp_size, lfh_offset).
    """
    raw_fp.seek(0, os.SEEK_END)
    file_size = raw_fp.tell()
    if file_size < 22:
        raise ManifestError("APK archive is too small to contain a ZIP EOCD record.")

    raw_fp.seek(file_size - 22)
    eocd = raw_fp.read(22)
    if len(eocd) != 22 or eocd[:4] != b"PK\x05\x06":
        raise ManifestError("APK archive must end with a comment-free ZIP EOCD record.")

    (
        disk_num,
        cd_disk,
        cd_entries_on_disk,
        cd_entries_total,
        cd_size,
        cd_offset,
        comment_len,
    ) = struct.unpack("<HHHHIIH", eocd[4:])
    if disk_num != 0 or cd_disk != 0:
        raise ManifestError("multi-disk ZIP archives are not allowed.")
    if cd_entries_on_disk != cd_entries_total:
        raise ManifestError("mismatched ZIP central directory entry counts in EOCD.")
    if cd_entries_total == 0 or cd_entries_total == 0xFFFF:
        raise ManifestError("empty or ZIP64 central directory entry count is not allowed.")
    if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        raise ManifestError("ZIP64 sentinel values are not allowed in EOCD.")
    if comment_len != 0:
        raise ManifestError("ZIP archive comments are not allowed.")
    if cd_offset + cd_size != file_size - 22:
        raise ManifestError(
            "ZIP central directory does not end immediately before EOCD."
        )

    if file_size >= 42:
        raw_fp.seek(file_size - 42)
        if raw_fp.read(4) == b"PK\x06\x07":
            raise ManifestError("ZIP64 end-of-central-directory locator is not allowed.")
    if cd_offset >= 20:
        raw_fp.seek(cd_offset - 20)
        if raw_fp.read(4) == b"PK\x06\x07":
            raise ManifestError("ZIP64 end-of-central-directory locator is not allowed.")

    if cd_size > MAX_CD_BYTES:
        raise ManifestError("ZIP central directory exceeds maximum allowed size.")

    raw_fp.seek(cd_offset)
    cd_bytes = raw_fp.read(cd_size)
    if len(cd_bytes) != cd_size:
        raise ManifestError("truncated ZIP central directory.")

    pos = 0
    seen_names: set[bytes] = set()
    manifest_entry: tuple[int, int, int, int, int] | None = None
    entry_count = 0
    while pos < cd_size:
        if pos + 46 > cd_size:
            raise ManifestError("truncated ZIP central directory file header.")
        if cd_bytes[pos : pos + 4] != b"PK\x01\x02":
            raise ManifestError("unexpected signature inside ZIP central directory.")
        (
            _ver_made,
            _ver_need,
            flag_bits,
            method,
            _mod_time,
            _mod_date,
            _crc32,
            comp_size,
            uncomp_size,
            name_len,
            extra_len,
            entry_comment_len,
            disk_start,
            _int_attrs,
            _ext_attrs,
            lfh_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd_bytes, pos + 4)

        entry_end = pos + 46 + name_len + extra_len + entry_comment_len
        if entry_end > cd_size:
            raise ManifestError("ZIP central directory entry exceeds bounds.")
        if disk_start != 0:
            raise ManifestError("multi-disk ZIP central directory entry is not allowed.")
        if (
            comp_size == 0xFFFFFFFF
            or uncomp_size == 0xFFFFFFFF
            or lfh_offset == 0xFFFFFFFF
        ):
            raise ManifestError("ZIP64 sentinel values are not allowed in central directory.")
        if lfh_offset + 30 > cd_offset:
            raise ManifestError("ZIP entry local header offset exceeds central directory start.")

        raw_name = cd_bytes[pos + 46 : pos + 46 + name_len]
        raw_extra = cd_bytes[pos + 46 + name_len : pos + 46 + name_len + extra_len]
        _reject_zip64_extra(raw_extra, "central directory")

        if b"\x00" in raw_name:
            raise ManifestError("APK archive contains ZIP entry name with NUL byte.")
        if raw_name in seen_names:
            raise ManifestError("APK archive contains duplicate ZIP entry.")
        seen_names.add(raw_name)

        if raw_name == b"AndroidManifest.xml":
            manifest_entry = (flag_bits, method, comp_size, uncomp_size, lfh_offset)
        elif raw_name.lower() == b"androidmanifest.xml":
            raise ManifestError("APK archive contains case-variant AndroidManifest.xml entry.")

        pos = entry_end
        entry_count += 1

    if entry_count != cd_entries_total:
        raise ManifestError("ZIP central directory entry count does not match EOCD.")
    if manifest_entry is None:
        raise ManifestError("APK must contain exactly one AndroidManifest.xml entry (found 0).")

    flag_bits, method, comp_size, uncomp_size, lfh_offset = manifest_entry
    if flag_bits & 0x01:
        raise ManifestError("encrypted AndroidManifest.xml entry is not allowed.")
    if method not in (0, 8):
        raise ManifestError(f"unsupported AndroidManifest.xml compression method {method}.")
    if uncomp_size > MAX_MANIFEST_BYTES:
        raise ManifestError("AndroidManifest.xml exceeds maximum allowed size.")

    raw_fp.seek(lfh_offset)
    lfh = raw_fp.read(30)
    if len(lfh) != 30 or lfh[:4] != b"PK\x03\x04":
        raise ManifestError("invalid local file header signature for AndroidManifest.xml.")
    (
        _l_ver,
        l_flag,
        l_method,
        _l_time,
        _l_date,
        _l_crc,
        l_comp,
        l_uncomp,
        l_name_len,
        l_extra_len,
    ) = struct.unpack("<HHHHHIIIHH", lfh[4:30])
    if lfh_offset + 30 + l_name_len + l_extra_len > cd_offset:
        raise ManifestError("AndroidManifest.xml local file header exceeds central directory start.")
    l_name = raw_fp.read(l_name_len)
    l_extra = raw_fp.read(l_extra_len)
    if len(l_name) != l_name_len or l_name != b"AndroidManifest.xml":
        raise ManifestError("AndroidManifest.xml local file header filename mismatch.")
    if len(l_extra) != l_extra_len:
        raise ManifestError("truncated local file header extra field for AndroidManifest.xml.")
    _reject_zip64_extra(l_extra, "AndroidManifest.xml local header", allow_zero_pad=True)
    if l_flag & 0x01:
        raise ManifestError("encrypted AndroidManifest.xml local header is not allowed.")
    if l_method != method:
        raise ManifestError("AndroidManifest.xml compression method mismatch between CD and LFH.")
    if (l_flag & 0x08) == 0 and (l_comp != comp_size or l_uncomp != uncomp_size):
        raise ManifestError("AndroidManifest.xml size mismatch between CD and LFH.")
    if lfh_offset + 30 + l_name_len + l_extra_len + comp_size > cd_offset:
        raise ManifestError("AndroidManifest.xml payload overlaps central directory.")

    return cd_entries_total, method, comp_size, uncomp_size, lfh_offset


def verify_apk(apk_path: str, forbidden_permissions: Iterable[str] = ()) -> None:
    """Extract and validate binary AndroidManifest.xml from an APK archive."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(apk_path, flags)
    except OSError as exc:
        raise ManifestError(f"APK file is missing, unreadable, or is a symlink: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError("APK path is not a regular file.")
        raw_fp = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise

    try:
        with raw_fp:
            cd_entries_total, method, comp_size, uncomp_size, lfh_offset = (
                _validate_zip_layout(raw_fp)
            )
            raw_fp.seek(0)
            with zipfile.ZipFile(raw_fp, "r") as zf:
                infos = zf.infolist()
                if len(infos) != cd_entries_total:
                    raise ManifestError("zipfile entry count disagrees with raw central directory.")
                seen_zip_names: set[str] = set()
                manifest_infos = []
                for entry in infos:
                    if entry.filename in seen_zip_names:
                        raise ManifestError("zipfile reported duplicate ZIP entry.")
                    seen_zip_names.add(entry.filename)
                    if entry.filename == "AndroidManifest.xml":
                        manifest_infos.append(entry)
                if len(manifest_infos) != 1:
                    raise ManifestError(
                        f"APK must contain exactly one AndroidManifest.xml entry (found {len(manifest_infos)})."
                    )
                info = manifest_infos[0]
                if (
                    info.header_offset != lfh_offset
                    or info.compress_type != method
                    or info.compress_size != comp_size
                    or info.file_size != uncomp_size
                ):
                    raise ManifestError("zipfile AndroidManifest.xml metadata disagrees with raw central directory.")
                if info.file_size > MAX_MANIFEST_BYTES:
                    raise ManifestError("AndroidManifest.xml exceeds maximum allowed size.")
                with zf.open(info, "r") as fp:
                    data = fp.read(MAX_MANIFEST_BYTES + 1)
    except ManifestError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
        raise ManifestError(f"failed to read APK archive: {exc}") from exc

    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("AndroidManifest.xml exceeds maximum allowed size.")
    if len(data) != uncomp_size:
        raise ManifestError("AndroidManifest.xml decompressed size disagrees with central directory.")

    verify_manifest_bytes(data, forbidden_permissions=forbidden_permissions)


# ---------------------------------------------------------------------------
# Self-test builder & regression suite
# ---------------------------------------------------------------------------


def _build_string_pool(strings: Sequence[str], *, utf8: bool = True) -> bytes:
    encoded_entries: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for s in strings:
        offsets.append(cursor)
        if utf8:
            raw = s.encode("utf-8", errors="surrogatepass")
            u16_len = len(s.encode("utf-16-le", errors="surrogatepass")) // 2
            b_len = len(raw)
            header = bytearray()
            if u16_len >= 0x80:
                header.extend([0x80 | ((u16_len >> 8) & 0x7F), u16_len & 0xFF])
            else:
                header.append(u16_len)
            if b_len >= 0x80:
                header.extend([0x80 | ((b_len >> 8) & 0x7F), b_len & 0xFF])
            else:
                header.append(b_len)
            entry = bytes(header) + raw + b"\x00"
        else:
            raw = s.encode("utf-16-le", errors="surrogatepass")
            u16_len = len(raw) // 2
            if u16_len >= 0x8000:
                header_bytes = struct.pack(
                    "<HH", 0x8000 | ((u16_len >> 16) & 0x7FFF), u16_len & 0xFFFF
                )
            else:
                header_bytes = struct.pack("<H", u16_len)
            entry = header_bytes + raw + b"\x00\x00"
        encoded_entries.append(entry)
        cursor += len(entry)

    blob = b"".join(encoded_entries)
    while len(blob) % 4 != 0:
        blob += b"\x00"

    header_size = 28
    strings_start = header_size + len(strings) * 4 if strings else 0
    flags = UTF8_FLAG if utf8 else 0
    offsets_blob = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    chunk_size = header_size + len(offsets_blob) + len(blob)
    header = struct.pack(
        "<HHI5I",
        RES_STRING_POOL_TYPE,
        header_size,
        chunk_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    return header + offsets_blob + blob


def _build_axml(
    nodes: Sequence[tuple],
    *,
    utf8: bool = True,
) -> bytes:
    """Build a synthetic binary AXML document for self-testing.

    Node tuples:
      ("ns_start", prefix, uri)
      ("ns_end", prefix, uri)
      ("start", ns, name, [(attr_ns, attr_name, res_id, v_type, v_data_or_str, raw_str_or_none), ...])
      ("end", ns, name)
    """
    strings: list[str] = []
    res_map: list[int] = []
    str_idx_by_key: dict[tuple[str, int | None], int] = {}

    def intern(text: str, res_id: int | None = None) -> int:
        # Resource-mapped attribute names must occupy distinct indices with matching res_id.
        key = (text, res_id)
        if key in str_idx_by_key:
            return str_idx_by_key[key]
        idx = len(strings)
        strings.append(text)
        res_map.append(res_id if res_id is not None else 0)
        str_idx_by_key[key] = idx
        return idx

    # Pre-intern resource-mapped attribute names first so resource_map stays compact.
    for node in nodes:
        if node[0] == "start":
            for a_ns, a_name, res_id, _v_type, _v_val, _raw in node[3]:
                if res_id is not None:
                    intern(a_name, res_id)

    body = bytearray()
    for node in nodes:
        kind = node[0]
        if kind in ("ns_start", "ns_end"):
            ctype = (
                RES_XML_START_NAMESPACE_TYPE
                if kind == "ns_start"
                else RES_XML_END_NAMESPACE_TYPE
            )
            p_idx = intern(node[1])
            u_idx = intern(node[2])
            body.extend(struct.pack("<HHIIIII", ctype, 16, 24, 1, NO_INDEX, p_idx, u_idx))
        elif kind == "start":
            e_ns, e_name, attrs = node[1], node[2], node[3]
            e_ns_idx = NO_INDEX if e_ns == "" else intern(e_ns)
            e_name_idx = intern(e_name)
            attr_bytes = bytearray()
            for a_ns, a_name, res_id, v_type, v_val, raw_str in attrs:
                a_ns_idx = NO_INDEX if a_ns == "" else intern(a_ns)
                a_name_idx = intern(a_name, res_id)
                a_raw_idx = NO_INDEX if raw_str is None else intern(raw_str)
                if v_type == TYPE_STRING and isinstance(v_val, str):
                    v_data = intern(v_val)
                else:
                    v_data = int(v_val)
                attr_bytes.extend(
                    struct.pack(
                        "<IIIHBBI",
                        a_ns_idx,
                        a_name_idx,
                        a_raw_idx,
                        8,
                        0,
                        v_type,
                        v_data,
                    )
                )
            chunk_size = 16 + 20 + len(attr_bytes)
            body.extend(
                struct.pack(
                    "<HHIIIIIHHHHHH",
                    RES_XML_START_ELEMENT_TYPE,
                    16,
                    chunk_size,
                    1,
                    NO_INDEX,
                    e_ns_idx,
                    e_name_idx,
                    20,
                    20,
                    len(attrs),
                    0,
                    0,
                    0,
                )
            )
            body.extend(attr_bytes)
        elif kind == "end":
            e_ns, e_name = node[1], node[2]
            e_ns_idx = NO_INDEX if e_ns == "" else intern(e_ns)
            e_name_idx = intern(e_name)
            body.extend(
                struct.pack(
                    "<HHIIIII",
                    RES_XML_END_ELEMENT_TYPE,
                    16,
                    24,
                    1,
                    NO_INDEX,
                    e_ns_idx,
                    e_name_idx,
                )
            )
        else:
            raise AssertionError(f"Unknown test node kind {kind}")

    sp_chunk = _build_string_pool(strings, utf8=utf8)
    rm_payload = struct.pack(f"<{len(res_map)}I", *res_map) if res_map else b""
    rm_chunk = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + len(rm_payload)) + rm_payload
    total_size = 8 + len(sp_chunk) + len(rm_chunk) + len(body)
    return struct.pack("<HHI", RES_XML_TYPE, 8, total_size) + sp_chunk + rm_chunk + bytes(body)


def run_self_test() -> int:
    passed = 0
    failed = 0

    def assert_pass(name: str, data: bytes, forbidden: Sequence[str] = ()) -> None:
        nonlocal passed, failed
        try:
            verify_manifest_bytes(data, forbidden_permissions=forbidden)
            passed += 1
        except ManifestError as exc:
            print(f"FAIL [verify-apk-manifest --self-test] expected PASS for '{name}', got: {exc}", file=sys.stderr)
            failed += 1

    def assert_fail(name: str, data: bytes, forbidden: Sequence[str] = ()) -> None:
        nonlocal passed, failed
        try:
            verify_manifest_bytes(data, forbidden_permissions=forbidden)
            print(f"FAIL [verify-apk-manifest --self-test] expected FAIL for '{name}', but passed.", file=sys.stderr)
            failed += 1
        except ManifestError:
            passed += 1

    def wrap_manifest(
        app_attrs: Sequence[tuple],
        *,
        extra_children: Sequence[tuple] = (),
        app_extra_ns: bool = False,
        utf8: bool = True,
    ) -> bytes:
        nodes: list[tuple] = [
            ("ns_start", "android", ANDROID_NS),
            ("start", "", "manifest", []),
        ]
        nodes.extend(extra_children)
        if app_extra_ns:
            nodes.append(("ns_start", "tools", "http://schemas.android.com/tools"))
        nodes.append(("start", "", "application", list(app_attrs)))
        nodes.append(("end", "", "application"))
        if app_extra_ns:
            nodes.append(("ns_end", "tools", "http://schemas.android.com/tools"))
        nodes.extend(
            [
                ("end", "", "manifest"),
                ("ns_end", "android", ANDROID_NS),
            ]
        )
        return _build_axml(nodes, utf8=utf8)

    allow_false = (ANDROID_NS, "allowBackup", RES_ID_ALLOW_BACKUP, TYPE_INT_BOOLEAN, 0, None)
    allow_true = (ANDROID_NS, "allowBackup", RES_ID_ALLOW_BACKUP, TYPE_INT_BOOLEAN, 0xFFFFFFFF, None)
    debug_false = (ANDROID_NS, "debuggable", RES_ID_DEBUGGABLE, TYPE_INT_BOOLEAN, 0, None)
    debug_true = (ANDROID_NS, "debuggable", RES_ID_DEBUGGABLE, TYPE_INT_BOOLEAN, 0xFFFFFFFF, None)
    test_false = (ANDROID_NS, "testOnly", RES_ID_TEST_ONLY, TYPE_INT_BOOLEAN, 0, None)
    test_true = (ANDROID_NS, "testOnly", RES_ID_TEST_ONLY, TYPE_INT_BOOLEAN, 0xFFFFFFFF, None)

    # Positive cases (UTF-8 and UTF-16LE, extra namespaces on <application>, explicit false)
    assert_pass("UTF-8 pool: allowBackup=false and debuggable=false", wrap_manifest([debug_false, allow_false], utf8=True))
    assert_pass("UTF-16LE pool: allowBackup=false, debuggable=false, testOnly=false", wrap_manifest([debug_false, test_false, allow_false], utf8=False))
    assert_pass("allowBackup=false with omitted debuggable/testOnly", wrap_manifest([allow_false]))
    assert_pass(
        "valid <application xmlns:tools=...> after sibling <queries> element",
        wrap_manifest(
            [allow_false],
            extra_children=[("start", "", "queries", []), ("end", "", "queries")],
            app_extra_ns=True,
        ),
    )
    assert_pass(
        "explicit fullBackupContent=false allowed",
        wrap_manifest(
            [
                allow_false,
                (ANDROID_NS, "fullBackupContent", RES_ID_FULL_BACKUP_CONTENT, TYPE_INT_BOOLEAN, 0, None),
            ]
        ),
    )
    assert_pass(
        "NoNet allowed permission passes when forbidden list checked",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.VIBRATE", "android.permission.VIBRATE")],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"),
    )

    # Negative / adversarial cases
    assert_fail("allowBackup=true", wrap_manifest([allow_true]))
    assert_fail(
        "allowBackup non-zero boolean (0x01)",
        wrap_manifest([(ANDROID_NS, "allowBackup", RES_ID_ALLOW_BACKUP, TYPE_INT_BOOLEAN, 1, None)]),
    )
    assert_fail(
        "allowBackup string literal 'false' instead of TYPE_INT_BOOLEAN",
        wrap_manifest([(ANDROID_NS, "allowBackup", RES_ID_ALLOW_BACKUP, TYPE_STRING, "false", "false")]),
    )
    assert_fail(
        "allowBackup resource reference (@0x7f050001)",
        wrap_manifest([(ANDROID_NS, "allowBackup", RES_ID_ALLOW_BACKUP, 0x01, 0x7F050001, None)]),
    )
    assert_fail("missing allowBackup attribute", wrap_manifest([debug_false]))
    assert_fail("duplicate allowBackup (false and true)", wrap_manifest([allow_false, allow_true]))
    assert_fail("duplicate allowBackup (false and false)", wrap_manifest([allow_false, allow_false]))
    assert_fail("debuggable=true", wrap_manifest([debug_true, allow_false]))
    assert_fail("testOnly=true", wrap_manifest([test_true, allow_false]))
    assert_fail(
        "android:dataExtractionRules declared on <application>",
        wrap_manifest(
            [
                allow_false,
                (ANDROID_NS, "dataExtractionRules", RES_ID_DATA_EXTRACTION_RULES, 0x01, 0x7F150001, None),
            ]
        ),
    )
    assert_fail(
        "android:fullBackupContent=@xml/... resource reference on <application>",
        wrap_manifest(
            [
                allow_false,
                (ANDROID_NS, "fullBackupContent", RES_ID_FULL_BACKUP_CONTENT, 0x01, 0x7F150002, None),
            ]
        ),
    )

    # Adversarial bypass #1: newline injection in android:label attempting to spoof allowBackup=false and close <application>
    assert_fail(
        "newline injection in android:label cannot spoof allowBackup=false or hide allowBackup=true",
        wrap_manifest(
            [
                (
                    ANDROID_NS,
                    "label",
                    0x01010001,
                    TYPE_STRING,
                    "KeePassWM\nA: android:allowBackup(0x01010280)=false\n  E: fake (line=1)",
                    "KeePassWM\nA: android:allowBackup(0x01010280)=false\n  E: fake (line=1)",
                ),
                allow_true,
                test_true,
            ]
        ),
    )

    # Adversarial bypass #2: duplicate sibling <application xmlns:x=...>
    assert_fail(
        "duplicate sibling <application xmlns:x=...> rejected",
        _build_axml(
            [
                ("ns_start", "android", ANDROID_NS),
                ("start", "", "manifest", []),
                ("start", "", "application", [allow_false]),
                ("end", "", "application"),
                ("ns_start", "x", "http://example.com"),
                ("start", "", "application", [allow_true, debug_true, test_true]),
                ("end", "", "application"),
                ("ns_end", "x", "http://example.com"),
                ("end", "", "manifest"),
                ("ns_end", "android", ANDROID_NS),
            ]
        ),
    )

    # Adversarial bypass #3: obfuscated namespace/name containing '=' paired with framework resource ID
    assert_fail(
        "obfuscated namespace with '=' and debuggable res_id (0x0101000f) rejected",
        wrap_manifest(
            [
                ("http://example.com/?a=b", "x=y", RES_ID_DEBUGGABLE, TYPE_INT_BOOLEAN, 0xFFFFFFFF, None),
                allow_false,
            ]
        ),
    )
    assert_fail(
        "obfuscated namespace with '=' and allowBackup res_id (0x01010280) rejected",
        wrap_manifest(
            [
                ("http://example.com/?a=b", "allowBackup", RES_ID_ALLOW_BACKUP, TYPE_INT_BOOLEAN, 0, None),
            ]
        ),
    )
    assert_fail(
        "obfuscated namespace with '=' and testOnly res_id (0x01010272) rejected",
        wrap_manifest(
            [
                ("http://example.com/?a=b", "t=1", RES_ID_TEST_ONLY, TYPE_INT_BOOLEAN, 0xFFFFFFFF, None),
                allow_false,
            ]
        ),
    )

    # Nested <application> spoofing
    assert_fail(
        "allowBackup=false inside nested <application> under <activity> rejected",
        _build_axml(
            [
                ("ns_start", "android", ANDROID_NS),
                ("start", "", "manifest", []),
                ("start", "", "application", []),
                ("start", "", "activity", []),
                ("start", "", "application", [allow_false]),
                ("end", "", "application"),
                ("end", "", "activity"),
                ("end", "", "application"),
                ("end", "", "manifest"),
                ("ns_end", "android", ANDROID_NS),
            ]
        ),
    )

    # Forbidden NoNet permission checks
    assert_fail(
        "NoNet forbidden INTERNET permission rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.INTERNET", "android.permission.INTERNET")],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )
    assert_fail(
        "NoNet forbidden permission via uses-permission-sdk-23 rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission-sdk-23",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.REQUEST_INSTALL_PACKAGES", None)],
                ),
                ("end", "", "uses-permission-sdk-23"),
            ],
        ),
        forbidden=("android.permission.REQUEST_INSTALL_PACKAGES",),
    )
    assert_fail(
        "NoNet uses-permission with resource reference name rejected (fail-closed)",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, 0x01, 0x7F120001, None)],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )

    assert_pass(
        "UTF-8 2-byte extended string length (>127 bytes) passes cleanly",
        wrap_manifest(
            [
                (ANDROID_NS, "label", 0x01010001, TYPE_STRING, "A" * 200, "A" * 200),
                allow_false,
            ],
            utf8=True,
        ),
    )

    assert_fail(
        "namespaced <foo:application> under <manifest> rejected",
        _build_axml(
            [
                ("ns_start", "android", ANDROID_NS),
                ("ns_start", "foo", "http://example.com/foo"),
                ("start", "", "manifest", []),
                ("start", "", "application", [allow_false]),
                ("end", "", "application"),
                ("start", "http://example.com/foo", "application", [allow_true]),
                ("end", "http://example.com/foo", "application"),
                ("end", "", "manifest"),
                ("ns_end", "foo", "http://example.com/foo"),
                ("ns_end", "android", ANDROID_NS),
            ]
        ),
    )

    assert_fail(
        "NoNet uses-permission resource reference with decoy rawValue rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, 0x01, 0x7F120001, "android.permission.VIBRATE")],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )

    assert_fail(
        "NoNet uses-permission with mismatched rawValue and typed string rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.VIBRATE", "android.permission.INTERNET")],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )

    assert_fail(
        "NoNet forbidden permission via uses-permission-sdk-m rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission-sdk-m",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.INTERNET", "android.permission.INTERNET")],
                ),
                ("end", "", "uses-permission-sdk-m"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )

    assert_fail(
        "namespaced <foo:uses-permission> under <manifest> rejected",
        _build_axml(
            [
                ("ns_start", "android", ANDROID_NS),
                ("ns_start", "foo", "http://example.com/foo"),
                ("start", "", "manifest", []),
                (
                    "start",
                    "http://example.com/foo",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.INTERNET", "android.permission.INTERNET")],
                ),
                ("end", "http://example.com/foo", "uses-permission"),
                ("start", "", "application", [allow_false]),
                ("end", "", "application"),
                ("end", "", "manifest"),
                ("ns_end", "foo", "http://example.com/foo"),
                ("ns_end", "android", ANDROID_NS),
            ]
        ),
        forbidden=("android.permission.INTERNET",),
    )

    assert_fail(
        "namespaced <foo:uses-permission-sdk-m> under <manifest> rejected",
        _build_axml(
            [
                ("ns_start", "android", ANDROID_NS),
                ("ns_start", "foo", "http://example.com/foo"),
                ("start", "", "manifest", []),
                (
                    "start",
                    "http://example.com/foo",
                    "uses-permission-sdk-m",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.ACCESS_NETWORK_STATE", None)],
                ),
                ("end", "http://example.com/foo", "uses-permission-sdk-m"),
                ("start", "", "application", [allow_false]),
                ("end", "", "application"),
                ("end", "", "manifest"),
                ("ns_end", "foo", "http://example.com/foo"),
                ("ns_end", "android", ANDROID_NS),
            ]
        ),
        forbidden=("android.permission.ACCESS_NETWORK_STATE",),
    )

    assert_fail(
        "embedded NUL byte in AXML string pool entry rejected",
        wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.INTERNET\x00", "android.permission.INTERNET\x00")],
                ),
                ("end", "", "uses-permission"),
            ],
        ),
        forbidden=("android.permission.INTERNET",),
    )

    # Malformed binary / truncation / trailing garbage / ZIP duplicate AndroidManifest.xml
    assert_fail("empty manifest bytes", b"")
    assert_fail("non-AXML plaintext XML rejected", b"<manifest><application android:allowBackup=\"false\"/></manifest>")
    assert_fail("trailing garbage bytes after root chunk rejected", wrap_manifest([allow_false]) + b"\x00\x00\x00\x00")
    assert_fail("truncated AXML rejected", wrap_manifest([allow_false])[:-4])

    # Duplicate AndroidManifest.xml entry in APK ZIP archive
    good_axml = wrap_manifest([allow_false])
    bad_axml = wrap_manifest([allow_true])
    with tempfile.TemporaryDirectory() as tmpdir:
        dup_apk = os.path.join(tmpdir, "dup.apk")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(dup_apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", good_axml)
                zf.writestr("AndroidManifest.xml", bad_axml)
        try:
            verify_apk(dup_apk)
            print("FAIL [verify-apk-manifest --self-test] expected FAIL for duplicate ZIP AndroidManifest.xml, but passed.", file=sys.stderr)
            failed += 1
        except ManifestError:
            passed += 1

        ok_apk = os.path.join(tmpdir, "ok.apk")
        with zipfile.ZipFile(ok_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", good_axml)
        try:
            verify_apk(ok_apk)
            passed += 1
        except ManifestError as exc:
            print(f"FAIL [verify-apk-manifest --self-test] expected PASS for valid APK ZIP, got: {exc}", file=sys.stderr)
            failed += 1

        # L1: Strictly ascending non-zero attribute resource IDs
        assert_fail(
            "L1: higher resource ID (appComponentFactory 0x0101057a) before allowBackup (0x01010280)",
            wrap_manifest(
                [
                    (ANDROID_NS, "appComponentFactory", 0x0101057A, TYPE_STRING, "androidx.core.app.CoreComponentFactory", None),
                    allow_false,
                ]
            ),
        )
        assert_fail(
            "L1: duplicate non-zero resource ID (debuggable=false twice) rejected",
            wrap_manifest([debug_false, debug_false, allow_false]),
        )
        assert_fail(
            "L1: <manifest> out-of-order non-zero resource IDs rejected",
            _build_axml(
                [
                    ("ns_start", "android", ANDROID_NS),
                    (
                        "start",
                        "",
                        "manifest",
                        [
                            (ANDROID_NS, "versionName", 0x0101021C, TYPE_STRING, "1.0", None),
                            (ANDROID_NS, "versionCode", 0x0101021B, 0x10, 1, None),
                        ],
                    ),
                    ("start", "", "application", [allow_false]),
                    ("end", "", "application"),
                    ("end", "", "manifest"),
                    ("ns_end", "android", ANDROID_NS),
                ]
            ),
        )
        assert_fail(
            "L1: <uses-permission> out-of-order non-zero resource IDs rejected",
            wrap_manifest(
                [allow_false],
                extra_children=[
                    (
                        "start",
                        "",
                        "uses-permission",
                        [
                            (ANDROID_NS, "maxSdkVersion", 0x01010271, 0x10, 34, None),
                            (ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.VIBRATE", None),
                        ],
                    ),
                    ("end", "", "uses-permission"),
                ],
            ),
        )
        assert_pass(
            "L1: <manifest> with unmapped package (res_id=0) and ascending resource IDs passes",
            _build_axml(
                [
                    ("ns_start", "android", ANDROID_NS),
                    (
                        "start",
                        "",
                        "manifest",
                        [
                            (ANDROID_NS, "versionCode", 0x0101021B, 0x10, 1, None),
                            (ANDROID_NS, "versionName", 0x0101021C, TYPE_STRING, "1.0", None),
                            ("", "package", None, TYPE_STRING, "io.github.wmdanor.keepasswm", None),
                        ],
                    ),
                    ("start", "", "application", [allow_false]),
                    ("end", "", "application"),
                    ("end", "", "manifest"),
                    ("ns_end", "android", ANDROID_NS),
                ]
            ),
        )

        # L2: Odd UTF-16 string pool entry offset rejected
        utf16_axml = bytearray(wrap_manifest([allow_false], utf8=False))
        # Root XML header is 8 bytes; string pool header is 28 bytes; first entry offset is at byte 36.
        orig_off0 = struct.unpack_from("<I", utf16_axml, 36)[0]
        struct.pack_into("<I", utf16_axml, 36, orig_off0 + 1)
        assert_fail("L2: odd UTF-16 string pool entry offset rejected", bytes(utf16_axml))

        # L3: Accurate dataExtractionRules error message (Android 12+ device-to-device transfer)
        try:
            verify_manifest_bytes(
                wrap_manifest(
                    [
                        allow_false,
                        (ANDROID_NS, "dataExtractionRules", RES_ID_DATA_EXTRACTION_RULES, 0x01, 0x7F150001, None),
                    ]
                )
            )
            print("FAIL [verify-apk-manifest --self-test] expected FAIL for dataExtractionRules wording check.", file=sys.stderr)
            failed += 1
        except ManifestError as exc:
            msg = str(exc)
            if "device-to-device transfer" in msg and "overrides allowBackup" not in msg:
                passed += 1
            else:
                print(f"FAIL [verify-apk-manifest --self-test] inaccurate L3 error message: {msg}", file=sys.stderr)
                failed += 1

        # Helper to construct raw stored ZIP entry (LFH + data) and matching CD header.
        def make_zip_pair(
            cd_name: bytes,
            data: bytes,
            lfh_offset: int,
            *,
            lfh_name: bytes | None = None,
            cd_extra: bytes = b"",
        ) -> tuple[bytes, bytes]:
            name_in_lfh = cd_name if lfh_name is None else lfh_name
            crc = zlib.crc32(data) & 0xFFFFFFFF
            lfh = struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                20,
                0,
                0,
                0,
                0,
                crc,
                len(data),
                len(data),
                len(name_in_lfh),
                0,
            ) + name_in_lfh + data
            cd = struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                20,
                20,
                0,
                0,
                0,
                0,
                crc,
                len(data),
                len(data),
                len(cd_name),
                len(cd_extra),
                0,
                0,
                0,
                0,
                lfh_offset,
            ) + cd_name + cd_extra
            return lfh, cd

        def make_eocd(cd_entries: int, cd_size: int, cd_offset: int, comment: bytes = b"") -> bytes:
            return struct.pack(
                "<4sHHHHIIH",
                b"PK\x05\x06",
                0,
                0,
                cd_entries,
                cd_entries,
                cd_size,
                cd_offset,
                len(comment),
            ) + comment

        def assert_apk_fail(name: str, apk_bytes: bytes, forbidden: Sequence[str] = ()) -> None:
            nonlocal passed, failed
            p = os.path.join(tmpdir, f"case_{passed}_{failed}.apk")
            with open(p, "wb") as f:
                f.write(apk_bytes)
            try:
                verify_apk(p, forbidden_permissions=forbidden)
                print(f"FAIL [verify-apk-manifest --self-test] expected FAIL for '{name}', but passed.", file=sys.stderr)
                failed += 1
            except ManifestError:
                passed += 1

        def assert_apk_pass(name: str, apk_bytes: bytes, forbidden: Sequence[str] = ()) -> None:
            nonlocal passed, failed
            p = os.path.join(tmpdir, f"case_{passed}_{failed}.apk")
            with open(p, "wb") as f:
                f.write(apk_bytes)
            try:
                verify_apk(p, forbidden_permissions=forbidden)
                passed += 1
            except ManifestError as exc:
                print(f"FAIL [verify-apk-manifest --self-test] expected PASS for '{name}', got: {exc}", file=sys.stderr)
                failed += 1

        # M1: Two-CD polyglot (real CD at cd_offset has allowBackup=true; decoy CD before EOCD is clean).
        # Python zipfile computes concat = len(decoy_cd) and shifts header_offset by +concat, so
        # the decoy CD stores lfh_offset = len(bad_lfh) - len(decoy_cd) to land squarely on good_lfh.
        bad_lfh, bad_cd = make_zip_pair(b"AndroidManifest.xml", bad_axml, 0)
        good_lfh, good_cd_dummy = make_zip_pair(b"AndroidManifest.xml", good_axml, len(bad_lfh))
        decoy_cd_size = len(good_cd_dummy)
        _, good_cd = make_zip_pair(b"AndroidManifest.xml", good_axml, len(bad_lfh) - decoy_cd_size)
        real_cd_off = len(bad_lfh) + len(good_lfh)
        polyglot_bytes = bad_lfh + good_lfh + bad_cd + good_cd + make_eocd(1, len(bad_cd), real_cd_off)
        poly_path = os.path.join(tmpdir, "polyglot_backup.apk")
        with open(poly_path, "wb") as f:
            f.write(polyglot_bytes)
        # Confirm this polyglot actually fools bare zipfile.ZipFile (returning good_axml).
        with zipfile.ZipFile(poly_path, "r") as zf:
            if zf.read("AndroidManifest.xml") != good_axml:
                print("FAIL [verify-apk-manifest --self-test] M1 polyglot did not reproduce zipfile shift.", file=sys.stderr)
                failed += 1
            else:
                passed += 1
        assert_apk_fail("M1: two-CD polyglot APK (allowBackup=true in real CD, clean decoy CD)", polyglot_bytes)

        # M1: Two-CD polyglot for NoNet (uses-permission-sdk-m INTERNET in real CD, clean decoy CD).
        nonet_bad_axml = wrap_manifest(
            [allow_false],
            extra_children=[
                (
                    "start",
                    "",
                    "uses-permission-sdk-m",
                    [(ANDROID_NS, "name", RES_ID_NAME, TYPE_STRING, "android.permission.INTERNET", "android.permission.INTERNET")],
                ),
                ("end", "", "uses-permission-sdk-m"),
            ],
        )
        nb_lfh, nb_cd = make_zip_pair(b"AndroidManifest.xml", nonet_bad_axml, 0)
        ng_lfh, ng_cd_dummy = make_zip_pair(b"AndroidManifest.xml", good_axml, len(nb_lfh))
        _, ng_cd = make_zip_pair(b"AndroidManifest.xml", good_axml, len(nb_lfh) - len(ng_cd_dummy))
        polyglot_nonet = nb_lfh + ng_lfh + nb_cd + ng_cd + make_eocd(1, len(nb_cd), len(nb_lfh) + len(ng_lfh))
        poly_nonet_path = os.path.join(tmpdir, "polyglot_nonet.apk")
        with open(poly_nonet_path, "wb") as f:
            f.write(polyglot_nonet)
        with zipfile.ZipFile(poly_nonet_path, "r") as zf:
            if zf.read("AndroidManifest.xml") != good_axml:
                print("FAIL [verify-apk-manifest --self-test] M1 NoNet polyglot did not reproduce zipfile shift.", file=sys.stderr)
                failed += 1
            else:
                passed += 1
        assert_apk_fail(
            "M1: two-CD polyglot NoNet APK (uses-permission-sdk-m INTERNET in real CD, clean decoy CD)",
            polyglot_nonet,
            forbidden=("android.permission.INTERNET",),
        )

        # M1: Signed-style APK Signing Block gap before cd_offset (with contiguous CD immediately before EOCD) passes.
        single_lfh, single_cd = make_zip_pair(b"AndroidManifest.xml", good_axml, 0)
        fake_sig_block = struct.pack("<Q", 24) + (b"\x00" * 16) + struct.pack("<Q", 24) + b"APK Sig Block 42"
        assert_apk_pass(
            "M1: APK with signing-block gap before cd_offset passes when CD ends at EOCD",
            single_lfh + fake_sig_block + single_cd + make_eocd(1, len(single_cd), len(single_lfh) + len(fake_sig_block)),
        )

        # M1: Comment, trailing extra EOCD, ZIP64 locator, ZIP64 sentinel, ZIP64 extra field, dup entry, LFH mismatch, case variant, NUL name, symlink
        assert_apk_fail(
            "M1: non-empty ZIP archive comment rejected",
            single_lfh + single_cd + make_eocd(1, len(single_cd), len(single_lfh), comment=b"comment"),
        )
        assert_apk_fail(
            "M1: trailing extra PK\\x05\\x06 after EOCD rejected",
            single_lfh + single_cd + make_eocd(1, len(single_cd), len(single_lfh)) + b"PK\x05\x06" + (b"\x00" * 18),
        )
        zip64_loc = b"PK\x06\x07" + (b"\x00" * 16)
        assert_apk_fail(
            "M1: ZIP64 EOCD locator before EOCD rejected",
            single_lfh + single_cd + zip64_loc + make_eocd(1, len(single_cd), len(single_lfh)),
        )
        assert_apk_fail(
            "M1: ZIP64 0xFFFF sentinel in EOCD rejected",
            single_lfh + single_cd + make_eocd(0xFFFF, len(single_cd), len(single_lfh)),
        )
        z64_lfh, z64_cd = make_zip_pair(
            b"AndroidManifest.xml",
            good_axml,
            0,
            cd_extra=struct.pack("<HHQ", 0x0001, 8, len(good_axml)),
        )
        assert_apk_fail(
            "M1: ZIP64 extra field (0x0001) in central directory rejected",
            z64_lfh + z64_cd + make_eocd(1, len(z64_cd), len(z64_lfh)),
        )
        dex1_lfh, dex1_cd = make_zip_pair(b"classes.dex", b"dex1", len(single_lfh))
        dex2_lfh, dex2_cd = make_zip_pair(b"classes.dex", b"dex2", len(single_lfh) + len(dex1_lfh))
        assert_apk_fail(
            "M1: duplicate non-manifest ZIP entry rejected",
            single_lfh + dex1_lfh + dex2_lfh + single_cd + dex1_cd + dex2_cd + make_eocd(
                3, len(single_cd) + len(dex1_cd) + len(dex2_cd), len(single_lfh) + len(dex1_lfh) + len(dex2_lfh)
            ),
        )
        mm_lfh, mm_cd = make_zip_pair(b"AndroidManifest.xml", good_axml, 0, lfh_name=b"OtherManifest_1.xml")
        assert_apk_fail(
            "M1: mismatched LFH filename rejected",
            mm_lfh + mm_cd + make_eocd(1, len(mm_cd), len(mm_lfh)),
        )
        cv_lfh, cv_cd = make_zip_pair(b"androidmanifest.xml", bad_axml, len(single_lfh))
        assert_apk_fail(
            "M1: case-variant androidmanifest.xml entry rejected",
            single_lfh + cv_lfh + single_cd + cv_cd + make_eocd(
                2, len(single_cd) + len(cv_cd), len(single_lfh) + len(cv_lfh)
            ),
        )
        nul_lfh, nul_cd = make_zip_pair(b"assets/a\x00b", b"x", len(single_lfh))
        assert_apk_fail(
            "M1: NUL byte in ZIP entry filename rejected",
            single_lfh + nul_lfh + single_cd + nul_cd + make_eocd(
                2, len(single_cd) + len(nul_cd), len(single_lfh) + len(nul_lfh)
            ),
        )
        sym_apk = os.path.join(tmpdir, "sym.apk")
        os.symlink(ok_apk, sym_apk)
        try:
            verify_apk(sym_apk)
            print("FAIL [verify-apk-manifest --self-test] expected FAIL for symlink APK, but passed.", file=sys.stderr)
            failed += 1
        except ManifestError:
            passed += 1

    if failed:
        print(f"FAIL [verify-apk-manifest --self-test]: {failed} failed, {passed} passed.", file=sys.stderr)
        return 1
    print(f"OK [verify-apk-manifest --self-test]: {passed}/{passed} binary manifest validation cases passed.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify compiled binary AndroidManifest.xml security invariants in an APK."
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in regression tests.")
    parser.add_argument(
        "--forbid-permission",
        action="append",
        default=[],
        help="Reject APKs declaring the specified permission (repeatable).",
    )
    parser.add_argument("apk", nargs="?", help="Path to APK archive to inspect.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.apk:
        parser.error("APK path is required unless --self-test is specified.")

    try:
        verify_apk(args.apk, forbidden_permissions=args.forbid_permission)
    except ManifestError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
