"""Response shapes for the static analysis endpoints (see docs/api-contract.md, proposed additions)."""
from typing import Optional

from pydantic import BaseModel


class Hashes(BaseModel):
    md5: str
    sha1: str
    sha256: str


class FileType(BaseModel):
    format: str
    description: str
    magic_bytes: str


class Triage(BaseModel):
    size_bytes: int
    hashes: Hashes
    file_type: FileType


class Section(BaseModel):
    name: str
    virtual_address: str
    virtual_size: int
    raw_size: int
    raw_offset: Optional[int] = None
    entropy: float
    characteristics: str
    executable: bool
    writable: bool
    high_entropy: bool
    packer_name_match: bool


class Overlay(BaseModel):
    present: bool
    offset: Optional[str] = None
    size: int = 0
    entropy: Optional[float] = None
    first_bytes: Optional[str] = None
    looks_like: Optional[str] = None


class Signature(BaseModel):
    present: bool
    verified: bool = False
    offset: Optional[int] = None
    size: Optional[int] = None
    note: str
    verification: Optional[dict] = None


class ResourceEntry(BaseModel):
    type: str
    language: str = ""
    name: str
    size: int
    entropy: Optional[float] = None
    embedded_pe: bool = False


class Resources(BaseModel):
    error: Optional[str] = None
    entries: list[ResourceEntry] = []
    truncated: bool = False


class Structure(BaseModel):
    parse_error: Optional[str] = None
    bits: Optional[int] = None
    machine: Optional[str] = None
    is_dll: Optional[bool] = None
    timestamp_raw: Optional[int] = None
    timestamp_utc: Optional[str] = None
    timestamp_note: Optional[str] = None
    entry_point_rva: Optional[str] = None
    image_base: Optional[str] = None
    subsystem: Optional[str] = None
    number_of_sections: Optional[int] = None
    sections: list[Section] = []
    overlay: Optional[Overlay] = None
    signature: Optional[Signature] = None


class ImportEntry(BaseModel):
    dll: str
    functions: list[str]


class ImportIndicator(BaseModel):
    dll: str
    function: str
    category: str
    note: str


class ArchiveEntry(BaseModel):
    name: str
    size: int
    compressed_size: int
    encrypted: bool


class ArchiveIndicator(BaseModel):
    type: str
    detail: str


class Archive(BaseModel):
    parse_error: Optional[str] = None
    entry_count: Optional[int] = None
    total_uncompressed_bytes: Optional[int] = None
    compression_ratio: Optional[float] = None
    entries: list[ArchiveEntry] = []
    indicators: list[ArchiveIndicator] = []


class PackingIndicator(BaseModel):
    type: str
    section: Optional[str] = None
    detail: str
    packer: Optional[str] = None


class Packing(BaseModel):
    overall_entropy: float
    indicators: list[PackingIndicator]
    assessment: str
    entropy_note: Optional[str] = None
    upx: Optional[dict] = None
    pyinstaller: Optional[dict] = None
    inside: list[str] = []


class Strings(BaseModel):
    ascii: list[str]
    utf16: list[str]
    truncated: bool


class IOCs(BaseModel):
    urls: list[str]
    ipv4: list[str]
    hosts: list[str] = []
    emails: list[str]
    registry_keys: list[str]
    file_paths: list[str]
    exfil_endpoints: list[str] = []
    gateway_urls: list[str] = []
    browser_data_paths: list[str] = []
    family_markers: list[str] = []


class GraphNode(BaseModel):
    id: str
    label: str
    kind: str
    depth: Optional[int] = None
    size_bytes: Optional[int] = None
    summary: Optional[dict] = None
    rules: Optional[dict] = None
    level: Optional[str] = None


class GraphEdge(BaseModel):
    source: str
    target: str
    type: str


class Graph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    limits: dict
    truncated: list[dict]
    unread: int = 0
    unread_locked: int = 0
    risk_propagation: str


class HeuristicHit(BaseModel):
    rule_id: str
    name: str
    strength: str
    techniques: list[str]
    evidence: list[dict]


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    rules: list[str]
    evidence_count: int
    basis: str


class YaraRule(BaseModel):
    artifact: str
    sha256: str
    rule: str


class YaraOut(BaseModel):
    rules: list[YaraRule]
    note: str


class StaticResultOut(BaseModel):
    analysis_id: str
    filename: str
    analyzed_at: str
    detected_type: str
    triage: Triage
    structure: Optional[Structure] = None
    pe_extra: Optional[dict] = None
    elf: Optional[dict] = None
    decoded_strings: Optional[dict] = None
    answer: Optional[dict] = None
    ml: Optional[dict] = None
    iocs_not_in_file: list[str] = []
    made_with: Optional[str] = None
    open_end: list[str] = []
    member_facts: Optional[dict] = None
    imports: list[ImportEntry]
    import_indicators: list[ImportIndicator]
    exports: list[str]
    archive: Optional[Archive] = None
    resources: Optional[Resources] = None
    packing: Packing
    strings: Strings
    iocs: IOCs
    coverage: dict[str, str]
    limitations: list[str]
    schema_version: int
    graph: Graph
    heuristics: list[HeuristicHit]
    mitre: list[MitreTechnique]
    risk: dict
    yara: YaraOut
