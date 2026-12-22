"""Authenticode check: does the signature match this file, and who signed it. Nothing is executed or downloaded.

What this verifies (all offline, from the file's own bytes):
- the digest signed inside the signature equals the Authenticode hash of this file (so the file was not changed after signing);
- the signer's RSA signature over the signed attributes is mathematically correct for the signer certificate in the blob;
- who the signer is (subject, issuer, validity dates, serial).

What it does NOT verify (reported as such, never guessed):
- that the certificate chain leads to a trusted root, revocation, and whether the certificate was valid at signing time
  (that needs the Windows trust store and a timestamp check). A valid result here does NOT mean "trusted".
"""
import hashlib
import struct

import pefile

SECURITY_DIR = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
HASHES = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
MAX_BLOB = 32 * 1024 * 1024


def authenticode_hash(data, pe: pefile.PE, algo: str) -> bytes | None:
    """Hash of the PE as defined by the Authenticode spec (skips checksum, certificate directory entry and the certificate table)."""
    make = HASHES.get(algo)
    if make is None:
        return None
    h = make()
    e_lfanew = pe.DOS_HEADER.e_lfanew
    opt = e_lfanew + 4 + 20  # start of the optional header
    checksum_off = opt + 64
    dir_off = opt + (112 if pe.OPTIONAL_HEADER.Magic == 0x20B else 96)  # start of the data directories
    cert_entry = dir_off + SECURITY_DIR * 8
    headers_end = pe.OPTIONAL_HEADER.SizeOfHeaders
    firsts = [x.PointerToRawData for x in pe.sections if x.SizeOfRawData]
    if firsts and min(firsts) < headers_end:  # packed files can have sections that start inside the header area (seen with UPX)
        headers_end = min(firsts)
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[SECURITY_DIR]
    size = len(data)
    if not (checksum_off + 4 <= cert_entry + 8 <= headers_end <= size):
        return None
    h.update(data[:checksum_off])
    h.update(data[checksum_off + 4:cert_entry])
    h.update(data[cert_entry + 8:headers_end])
    hashed = headers_end
    for s in sorted(pe.sections, key=lambda x: x.PointerToRawData):
        if s.SizeOfRawData == 0:
            continue
        start, end = s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData
        if end > size:
            return None
        h.update(data[start:end])
        hashed += s.SizeOfRawData
    cert_start = sec.VirtualAddress  # for this directory the "address" is a file offset
    if size > hashed:
        extra_end = min(size, cert_start) if cert_start >= hashed else size
        h.update(data[hashed:extra_end])
        if cert_start >= hashed:
            h.update(data[cert_start + sec.Size:])  # anything behind the signature counts as part of the file
    return h.digest()


def _signed_data(blob: bytes):
    from asn1crypto import cms

    info = cms.ContentInfo.load(blob)
    if info["content_type"].native != "signed_data":
        raise ValueError("not a PKCS#7 SignedData")
    return info["content"]


def _spc_digest(sd) -> tuple[str, bytes, bytes]:
    """(digest algorithm, signed file digest, raw content bytes that the signer hashed)."""
    from asn1crypto import algos

    eci = sd["encap_content_info"]
    if eci["content_type"].dotted != SPC_INDIRECT_DATA:
        raise ValueError("not an Authenticode (SpcIndirectDataContent) signature")
    content = eci["content"]
    raw = content.contents  # contents of the SpcIndirectDataContent SEQUENCE: Authenticode hashes these without the outer tag and length
    seq = content.parsed
    di = algos.DigestInfo.load(seq[1].dump())
    return di["digest_algorithm"]["algorithm"].native, di["digest"].native, raw


def _name(x509_name) -> str:
    d = x509_name.native
    parts = [d.get(k) for k in ("common_name", "organization_name", "country_name") if d.get(k)]
    return ", ".join(str(p) for p in parts) or x509_name.human_friendly


def _find_signer_cert(sd, signer):
    sid = signer["sid"]
    if sid.name != "issuer_and_serial_number":
        return None
    want_issuer, want_serial = sid.chosen["issuer"], sid.chosen["serial_number"].native
    for c in sd["certificates"]:
        if c.name != "certificate":
            continue
        cert = c.chosen
        if cert.serial_number == want_serial and cert.issuer == want_issuer:
            return cert
    return None


def _verify_rsa(cert, signer, content_raw: bytes) -> tuple[bool | None, str]:
    """Check message-digest attribute and the RSA signature over the signed attributes. None = could not check."""
    from asn1crypto import core
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    algo = signer["digest_algorithm"]["algorithm"].native
    make = HASHES.get(algo)
    if make is None:
        return None, f"digest algorithm {algo} not supported"
    attrs = signer["signed_attrs"]
    if not attrs:
        return None, "no signed attributes"
    by_type = {a["type"].native: a["values"][0] for a in attrs}
    md = by_type.get("message_digest")
    if md is None or md.native != make(content_raw).digest():
        return False, "message-digest attribute does not match the signed content"
    pub = serialization.load_der_public_key(cert.public_key.dump())
    if not isinstance(pub, rsa.RSAPublicKey):
        return None, "signer key is not RSA (not checked)"
    # The signature covers the attributes re-encoded with an explicit SET tag.
    signed = b"\x31" + attrs.dump()[1:]
    sig_algo = signer["signature_algorithm"]["algorithm"].native
    if sig_algo not in ("rsassa_pkcs1v15", "rsa", "sha1_rsa", "sha256_rsa", "sha384_rsa", "sha512_rsa", "md5_rsa"):
        return None, f"signature algorithm {sig_algo} not supported"
    try:
        pub.verify(signer["signature"].native, signed, padding.PKCS1v15(), {"md5": hashes.MD5, "sha1": hashes.SHA1, "sha256": hashes.SHA256,
                   "sha384": hashes.SHA384, "sha512": hashes.SHA512}[algo]())
    except InvalidSignature:
        return False, "RSA signature does not match the signer certificate"
    return True, "RSA signature matches the signer certificate"


def _cert_info(cert) -> dict:
    return {
        "subject": _name(cert.subject),
        "issuer": _name(cert.issuer),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert["tbs_certificate"]["validity"]["not_before"].native.isoformat(),
        "not_after": cert["tbs_certificate"]["validity"]["not_after"].native.isoformat(),
    }


def _unsigned_room(table: bytes) -> int:
    """Bytes in the certificate table that belong to no signature. The table is not covered by the signature, so data can be hidden there."""
    at = extra = 0
    while at + 8 <= len(table):
        n = struct.unpack_from("<I", table, at)[0]
        if n < 8 or at + n > len(table):
            break
        body = table[at + 8:at + n]
        if body[:1] == b"\x30" and len(body) > 4:
            k = body[1] & 127 if body[1] & 128 else 0
            used = 2 + k + (int.from_bytes(body[2:2 + k], "big") if k else body[1])
            extra += len(body[used:].rstrip(b"\0"))
        at += (n + 7) & ~7
    return extra + len(table[at:].rstrip(b"\0"))


def verify(data, pe: pefile.PE) -> dict:
    """Never raises. `integrity` is one of: valid_for_this_file, file_modified_after_signing, signature_broken, not_checked."""
    out = {"integrity": "not_checked", "digest_match": None, "signature_math": None, "signer": None, "signers": 0,
           "chain": "not checked (needs the OS trust store, revocation and a timestamp check)", "detail": ""}
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[SECURITY_DIR]
    off, length = sec.VirtualAddress, sec.Size
    try:
        out["unreadable"] = True
        if length < 8 or off <= 0 or off + length > len(data):
            out["detail"] = "certificate table is missing or outside the file"
            return out
        if length > MAX_BLOB:
            out["detail"], out["unreadable"] = "certificate table is too large to check", False
            return out
        dw_len, rev, ctype = struct.unpack("<IHH", bytes(data[off:off + 8]))
        if ctype != 2 or dw_len < 8 or dw_len > length:
            out["detail"] = "unsupported certificate entry (only PKCS#7 signatures are read)"
            return out
        blob = bytes(data[off + 8:off + dw_len])
        out["hidden_bytes"] = _unsigned_room(bytes(data[off:off + length]))
        sd = _signed_data(blob)
        out["unreadable"] = False
        algo, signed_digest, content_raw = _spc_digest(sd)
        actual = authenticode_hash(data, pe, algo)
        if actual is None:
            out["detail"] = f"could not compute the {algo} file hash"
            return out
        out["digest_algorithm"] = algo
        out["digest_match"] = actual == signed_digest
        signers = list(sd["signer_infos"])
        out["signers"] = len(signers)
        if not signers:
            out["detail"] = "no signer in the signature"
            return out
        cert = _find_signer_cert(sd, signers[0])
        if cert is not None:
            out["signer"] = _cert_info(cert)
            ok, why = _verify_rsa(cert, signers[0], content_raw)
            out["signature_math"], out["signature_detail"] = ok, why
        else:
            out["signature_detail"] = "signer certificate is not inside the signature"
        if not out["digest_match"]:
            out["integrity"] = "file_modified_after_signing"
        elif out["signature_math"] is False:
            out["integrity"] = "signature_broken"
        elif out["signature_math"]:
            out["integrity"] = "valid_for_this_file"
        else:
            out["integrity"] = "not_checked"
        out["detail"] = "Offline check only. valid_for_this_file means the signed parts of the file were not changed, not that the signer is trusted. The table of the signature itself is not signed."
    except Exception as exc:  # hostile or damaged blobs must never stop the analysis
        out["integrity"], out["signature_math"], out["detail"] = "not_checked", None, f"could not read the signature ({type(exc).__name__})"
    return out
