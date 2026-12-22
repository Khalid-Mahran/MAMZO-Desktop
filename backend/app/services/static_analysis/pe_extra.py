"""Extra PE facts an analyst expects: imphash, .NET metadata, header anomalies, TLS callbacks. Read-only, never raises."""
import struct

import pefile

SCN_EXEC, SCN_WRITE = 0x20000000, 0x80000000


def _dotnet(pe, data) -> dict | None:
    try:
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= 14:  # a header with fewer directories has no CLR entry
            return None
        ent = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if not ent.VirtualAddress or not ent.Size:
            return None
        cor = pe.get_data(ent.VirtualAddress, min(ent.Size, 72))
        cb, major, minor, md_rva, md_size, flags = struct.unpack_from("<IHHIII", cor, 0)
        info = {"runtime_version": f"{major}.{minor}", "il_only": bool(flags & 1), "strong_name_signed": bool(flags & 8),
                "metadata_version": None, "streams": [], "note": "CLR header and metadata root only; managed code is not decompiled. The header version is 2.5 for every .NET since 2.0; the metadata version names the runtime."}
        md = pe.get_data(md_rva, min(md_size, 4096))
        if md[:4] != b"BSJB":
            info["note"] += " Metadata root not found."
            return info
        vlen = struct.unpack_from("<I", md, 12)[0]
        info["metadata_version"] = md[16:16 + min(vlen, 64)].split(b"\x00")[0].decode("ascii", "replace")
        off = 16 + vlen
        n = struct.unpack_from("<H", md, off + 2)[0]
        off += 4
        for _ in range(min(n, 12)):
            o, sz = struct.unpack_from("<II", md, off)
            nm_end = md.index(b"\x00", off + 8)
            info["streams"].append({"name": md[off + 8:nm_end].decode("ascii", "replace"), "size": sz})
            off = (nm_end + 4) & ~3
        names = {s["name"] for s in info["streams"]}
        info["unusual_streams"] = sorted(names - {"#~", "#-", "#Strings", "#US", "#GUID", "#Blob"})
        return info
    except Exception:
        return {"runtime_version": None, "note": "A CLR header is present but could not be read."}


def _repro(pe) -> bool:
    """Debug entry type 16: the linker wrote a hash where the build time normally is."""
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(d) < 7 or not d[6].VirtualAddress:
        return False
    try:
        raw = pe.get_data(d[6].VirtualAddress, min(d[6].Size, 28 * 32))
    except pefile.PEFormatError:
        return False
    return any(struct.unpack_from("<I", raw, i + 12)[0] == 16 for i in range(0, len(raw) - 27, 28))


def describe(pe, data) -> dict:
    out = {"imphash": None, "dotnet": None, "anomalies": [], "tls_callbacks": None, "rich_header": None}
    try:
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        pass
    out["dotnet"] = _dotnet(pe, data)
    an = out["anomalies"]
    try:
        for s in pe.sections:
            ch = s.Characteristics
            nm = s.Name.rstrip(b"\x00").decode("latin-1")
            if ch & SCN_EXEC and ch & SCN_WRITE:
                an.append({"type": "writable_and_executable_section", "detail": f"{nm} is both writable and executable"})
            if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000 and ch & SCN_EXEC:
                an.append({"type": "empty_on_disk_executable_section", "detail": f"{nm}: no bytes on disk, {s.Misc_VirtualSize} in memory"})
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep:
            sec = pe.get_section_by_rva(ep)
            if sec is None:
                an.append({"type": "entry_point_outside_sections", "detail": f"entry point RVA 0x{ep:x} is not inside any section"})
            else:
                nm = sec.Name.rstrip(b"\x00").decode("latin-1")
                first = pe.sections[0]
                if sec is not first and nm.lower() not in (".text", "code", ".code", "init", ".itext"):
                    an.append({"type": "entry_point_in_unusual_section", "detail": f"entry point is in {nm}, not the first or code section"})
        ts = pe.FILE_HEADER.TimeDateStamp
        repro = any(d.struct.Type == 16 for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []) or _repro(pe)
        out["timestamp_is_hash"] = repro
        if repro:
            pass  # a reproducible build: the field holds a hash of the file, not a time
        elif ts == 0:
            an.append({"type": "zero_timestamp", "detail": "compile timestamp is 0 (stripped or reproducible build)"})
        elif ts > 1893456000:  # after 2030
            an.append({"type": "future_timestamp", "detail": "compile timestamp is far in the future (likely forged)"})
        want = pe.OPTIONAL_HEADER.CheckSum
        if want and len(data) <= 32 * 1024 * 1024 and want != pe.generate_checksum():  # the checksum routine is slow in pure Python
            an.append({"type": "checksum_mismatch", "detail": "header checksum does not match the file"})
    except Exception:
        pass
    try:
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls is None and pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]])
            tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls is not None:
            cb = tls.struct.AddressOfCallBacks
            n = 0
            if cb:
                base = pe.OPTIONAL_HEADER.ImageBase
                width = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
                rva = cb - base
                for k in range(16):
                    v = int.from_bytes(pe.get_data(rva + k * width, width), "little")
                    if not v:
                        break
                    n += 1
            out["tls_callbacks"] = n
            if n:
                an.append({"type": "tls_callbacks", "detail": f"{n} TLS callback(s) run before the entry point"})
    except Exception:
        pass
    try:
        rich = pe.parse_rich_header()  # not read by itself when the file is loaded the quick way
        if rich and rich.get("clear_data"):
            import hashlib
            out["rich_header"] = hashlib.md5(bytes(rich["clear_data"])).hexdigest()
    except Exception:
        pass
    return out
