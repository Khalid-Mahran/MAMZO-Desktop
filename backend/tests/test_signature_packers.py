"""Authenticode check (offline) and known packer section names. Signed files are built here with a throwaway key."""
import datetime
import hashlib
import importlib.util
import os
import struct
import tempfile

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("SECRET_KEY", "test")
os.environ.setdefault("QUARANTINE_DIR", tempfile.mkdtemp())

import pefile  # noqa: E402
import pytest  # noqa: E402
from asn1crypto import core  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from app.services.static_analysis import authenticode, pipeline  # noqa: E402

SMOKE = os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "smoke_test.py")


def tiny_pe() -> bytes:
    if not os.path.exists(SMOKE):
        pytest.skip("packaging/smoke_test.py not found")
    spec = importlib.util.spec_from_file_location("smoke_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tiny_pe()


def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    ln = bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big"))
    return bytes([tag]) + ln + body


def oid(dotted: str) -> bytes:
    return core.ObjectIdentifier(dotted).dump()


SHA256 = tlv(0x30, oid("2.16.840.1.101.3.4.2.1") + b"\x05\x00")
SPC_INDIRECT, CT, MD = "1.3.6.1.4.1.311.2.1.4", "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"


def plain_hash(data: bytes) -> bytes:
    """Independent Authenticode hash for the tiny PE: the file without checksum and certificate-directory entry (no sections overlap)."""
    pe = pefile.PE(data=data, fast_load=True)
    opt = pe.DOS_HEADER.e_lfanew + 24
    ck, ce = opt + 64, opt + 96 + 4 * 8
    return hashlib.sha256(data[:ck] + data[ck + 4:ce] + data[ce + 8:]).digest()


def sign(pe_bytes: bytes, cn: str = "Test Signer") -> bytes:
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.COUNTRY_NAME, "EG")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0x1234ABCD).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    inner = (tlv(0x30, oid("1.3.6.1.4.1.311.2.1.15") + tlv(0x30, b""))
             + tlv(0x30, SHA256 + tlv(0x04, plain_hash(pe_bytes))))
    eci = tlv(0x30, oid(SPC_INDIRECT) + tlv(0xA0, tlv(0x30, inner)))
    attrs = (tlv(0x30, oid(CT) + tlv(0x31, oid(SPC_INDIRECT)))
             + tlv(0x30, oid(MD) + tlv(0x31, tlv(0x04, hashlib.sha256(inner).digest()))))
    sig = key.sign(tlv(0x31, attrs), padding.PKCS1v15(), hashes.SHA256())
    serial = core.Integer(0x1234ABCD).dump()
    signer = tlv(0x30, core.Integer(1).dump() + tlv(0x30, cert.issuer.public_bytes() + serial) + SHA256
                 + tlv(0xA0, attrs) + tlv(0x30, oid("1.2.840.113549.1.1.1") + b"\x05\x00") + tlv(0x04, sig))
    signed = tlv(0x30, core.Integer(1).dump() + tlv(0x31, SHA256) + eci
                 + tlv(0xA0, cert.public_bytes(serialization.Encoding.DER)) + tlv(0x31, signer))
    blob = tlv(0x30, oid("1.2.840.113549.1.7.2") + tlv(0xA0, signed))
    entry = struct.pack("<IHH", 8 + len(blob), 0x200, 2) + blob
    entry += b"\x00" * ((-len(entry)) % 8)
    pe = pefile.PE(data=pe_bytes)
    pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = len(pe_bytes)
    pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = len(entry)
    out = pe.write()
    pe.close()
    return out + entry


def verify(data: bytes) -> dict:
    pe = pefile.PE(data=data, fast_load=True)
    return authenticode.verify(data, pe)


def test_signature_that_fits_the_file():
    r = verify(sign(tiny_pe()))
    assert r["integrity"] == "valid_for_this_file" and r["digest_match"] is True and r["signature_math"] is True
    assert r["signer"]["subject"].startswith("Test Signer") and r["signer"]["serial"] == "1234abcd"
    assert "not checked" in r["chain"]  # never claims the signer is trusted


def test_file_changed_after_signing():
    signed = bytearray(sign(tiny_pe()))
    signed[0x200] ^= 0xFF  # one code byte
    r = verify(bytes(signed))
    assert r["integrity"] == "file_modified_after_signing" and r["digest_match"] is False


def test_broken_signature_value():
    data = sign(tiny_pe())
    pe = pefile.PE(data=data, fast_load=True)
    off = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress
    size = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size
    bad = bytearray(data)
    bad[off + size - 20] ^= 0xFF  # inside the RSA signature value (the last bytes before padding)
    r = verify(bytes(bad))
    assert r["integrity"] in ("signature_broken", "not_checked") and r["signature_math"] is not True


def test_garbage_and_truncated_signatures_never_crash():
    data = sign(tiny_pe())
    pe = pefile.PE(data=data, fast_load=True)
    off = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress
    for cut in (9, 40, 200, 400):
        bad = data[:off + cut]
        p = pefile.PE(data=bad, fast_load=True)
        p.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = cut
        assert verify(p.write())["integrity"] == "not_checked"
    junk = tiny_pe() + struct.pack("<IHH", 64, 0x200, 2) + os.urandom(56)
    pe2 = pefile.PE(data=junk, fast_load=True)
    pe2.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress = len(tiny_pe())
    pe2.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size = 64
    assert verify(pe2.write() + b"")["integrity"] == "not_checked"


def test_unsigned_file_has_no_verification():
    st = pipeline.analyze_artifact("t", "t.exe", "pe", tiny_pe())
    assert st["structure"]["signature"]["present"] is False and "verification" not in st["structure"]["signature"]


def test_pipeline_reports_signature_and_flags_a_modified_one():
    good = sign(tiny_pe())
    st = pipeline.analyze("t", "t.exe", "pe", good)
    assert st["structure"]["signature"]["verification"]["integrity"] == "valid_for_this_file"
    assert st["structure"]["signature"]["verified"] is False  # trust is never claimed
    assert not any(h["rule_id"] == "H-SIGBAD" for h in st["heuristics"])
    bad = bytearray(good)
    bad[0x200] ^= 0xFF
    st = pipeline.analyze("t", "t.exe", "pe", bytes(bad))
    hit = next(h for h in st["heuristics"] if h["rule_id"] == "H-SIGBAD")
    assert hit["strength"] == "weak" and "T1036.001" not in [m["technique_id"] for m in st["mitre"]]


@pytest.mark.parametrize("name,packer", [(".vmp0", "VMProtect"), (".aspack", "ASPack"), (".MPRESS1", "MPRESS"),
                                         (".themida", "Themida/WinLicense"), ("PEC2", "PECompact"), (".nsp1", "NsPack"),
                                         (".enigma1", "Enigma Protector"), (".petite", "Petite")])
def test_known_packer_section_names(name, packer):
    pe = pefile.PE(data=tiny_pe())
    pe.sections[0].Name = name.encode().ljust(8, b"\x00")
    data = pe.write()
    st = pipeline.analyze("t", "t.exe", "pe", data)
    hit = [i for i in st["packing"]["indicators"] if i["type"] == "known_packer_section"]
    assert hit and hit[0]["packer"] == packer
    rule = next(h for h in st["heuristics"] if h["rule_id"] == "H-PACKER2")
    assert rule["strength"] == "weak"  # a section name can be forged
    assert not any(h["rule_id"] == "H-PACKER" for h in st["heuristics"])  # that rule stays UPX only


def test_normal_section_names_are_not_flagged():
    st = pipeline.analyze("t", "t.exe", "pe", tiny_pe())
    assert not any(i["type"] == "known_packer_section" for i in st["packing"]["indicators"])
    assert not any(h["rule_id"] == "H-PACKER2" for h in st["heuristics"])
