#!/usr/bin/env python3
"""Read an IPSW ZIP directory using HTTP range requests; do not download the 9 GB archive."""
import binascii
import plistlib
import struct
import urllib.request
import zlib

URL = (
    "https://updates.cdn-apple.com/2025SummerFCS/fullrestores/093-20981/"
    "FB2735B0-A2A2-43AB-8483-331E776BF71F/"
    "iPhone14,7_18.6.2_22G100_Restore.ipsw"
)
EXPECTED_SIZE = 9_178_153_651


def get_range(start, end):
    req = urllib.request.Request(URL, headers={
        "Accept-Encoding": "identity",
        "Range": f"bytes={start}-{end}",
        "User-Agent": "iDroid-firmware-index/1.0",
    })
    with urllib.request.urlopen(req, timeout=60) as response:
        if response.status != 206:
            raise RuntimeError(f"expected HTTP 206 for range, got {response.status}")
        data = response.read()
        content_range = response.headers.get("Content-Range", "")
        if not content_range.endswith(f"/{EXPECTED_SIZE}"):
            raise RuntimeError(f"unexpected Content-Range: {content_range}")
        return data


def u16(b, p):
    return struct.unpack_from("<H", b, p)[0]


def u32(b, p):
    return struct.unpack_from("<I", b, p)[0]


def u64(b, p):
    return struct.unpack_from("<Q", b, p)[0]


def extract_member(member):
    name, size, compressed, method, crc, offset = member
    header = get_range(offset, offset + 29)
    if u32(header, 0) != 0x04034B50:
        raise RuntimeError(f"invalid local header for {name}")
    data_offset = offset + 30 + u16(header, 26) + u16(header, 28)
    payload = get_range(data_offset, data_offset + compressed - 1)
    if method == 8:
        payload = zlib.decompress(payload, -15)
    elif method != 0:
        raise RuntimeError(f"unsupported compression method {method} for {name}")
    if len(payload) != size or (binascii.crc32(payload) & 0xFFFFFFFF) != crc:
        raise RuntimeError(f"size/CRC mismatch for {name}")
    return payload


def describe_plists(members):
    by_name = {m[0]: m for m in members}
    for name in ("Restore.plist", "BuildManifest.plist"):
        if name not in by_name:
            continue
        root = plistlib.loads(extract_member(by_name[name]))
        print(f"PLIST\t{name}\tkeys={','.join(sorted(root.keys()))}")
        if name == "Restore.plist":
            for key, value in sorted(root.items()):
                if not isinstance(value, (dict, list, bytes)):
                    print(f"RESTORE\t{key}\t{value}")
            continue
        for identity in root.get("BuildIdentities", []):
            info = identity.get("Info", {})
            manifest = identity.get("Manifest", {})
            print("IDENTITY\t" + "\t".join(str(info.get(k, "")) for k in
                  ("DeviceClass", "ProductType", "Variant", "BuildTrain")))
            for component, record in sorted(manifest.items()):
                cinfo = record.get("Info", {})
                path = cinfo.get("Path", record.get("Path", ""))
                if path or any(s in component.lower() for s in ("system", "cryptex", "tree")):
                    digest = record.get("Digest", b"")
                    if isinstance(digest, bytes):
                        digest = digest.hex()
                    print(f"COMPONENT\t{component}\t{path}\t"
                          f"encrypted={record.get('IsEncrypted', '')}\tsha1={digest}")


def main():
    tail_start = EXPECTED_SIZE - 65_536
    tail = get_range(tail_start, EXPECTED_SIZE - 1)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise RuntimeError("ZIP end-of-central-directory not found")

    count = u16(tail, eocd + 10)
    cd_size = u32(tail, eocd + 12)
    cd_offset = u32(tail, eocd + 16)
    if count == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        locator = eocd - 20
        if locator < 0 or u32(tail, locator) != 0x07064B50:
            raise RuntimeError("ZIP64 locator not found")
        zip64_offset = u64(tail, locator + 8)
        record = get_range(zip64_offset, zip64_offset + 55)
        if u32(record, 0) != 0x06064B50:
            raise RuntimeError("invalid ZIP64 end record")
        count = u64(record, 32)
        cd_size = u64(record, 40)
        cd_offset = u64(record, 48)
    if cd_size > 32 * 1024 * 1024:
        raise RuntimeError(f"central directory unexpectedly large: {cd_size}")
    cd = get_range(cd_offset, cd_offset + cd_size - 1)

    selected = []
    pos = 0
    while pos + 46 <= len(cd) and u32(cd, pos) == 0x02014B50:
        method = u16(cd, pos + 10)
        crc = u32(cd, pos + 16)
        compressed = u32(cd, pos + 20)
        size = u32(cd, pos + 24)
        name_len = u16(cd, pos + 28)
        extra_len = u16(cd, pos + 30)
        comment_len = u16(cd, pos + 32)
        local_offset = u32(cd, pos + 42)
        name_start = pos + 46
        name = cd[name_start:name_start + name_len].decode("utf-8", "replace")
        extra = cd[name_start + name_len:name_start + name_len + extra_len]

        if compressed == 0xFFFFFFFF or size == 0xFFFFFFFF or local_offset == 0xFFFFFFFF:
            q = 0
            while q + 4 <= len(extra):
                tag, length = struct.unpack_from("<HH", extra, q)
                field = extra[q + 4:q + 4 + length]
                if tag == 1:
                    r = 0
                    if size == 0xFFFFFFFF:
                        size = u64(field, r); r += 8
                    if compressed == 0xFFFFFFFF:
                        compressed = u64(field, r); r += 8
                    if local_offset == 0xFFFFFFFF:
                        local_offset = u64(field, r)
                    break
                q += 4 + length

        lower = name.lower()
        if (lower.endswith(".dmg.aea") or "devicetree" in lower
                or lower.endswith("buildmanifest.plist")
                or lower.endswith("restore.plist")):
            selected.append((name, size, compressed, method, crc, local_offset))
        pos += 46 + name_len + extra_len + comment_len

    print(f"IPSW={URL}")
    print(f"ENTRIES={count} CENTRAL_DIRECTORY_BYTES={cd_size}")
    for name, size, compressed, method, crc, offset in selected:
        print(f"MEMBER\t{name}\t{size}\t{compressed}\tmethod={method}\tcrc={crc:08x}\theader={offset}")
    describe_plists(selected)
    if pos != len(cd):
        print(f"CENTRAL_DIRECTORY_REMAINDER={len(cd) - pos}")


if __name__ == "__main__":
    main()
