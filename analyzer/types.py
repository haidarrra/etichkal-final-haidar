"""Kontrak hasil analisis antara parser dan worker.

Setiap parser mengembalikan satu AnalysisResult. Finding, MetaItem, dan Ioc
adalah struktur yang disimpan ke tabel; teks mentah dokumen tidak masuk ke
database.
"""

from __future__ import annotations

from dataclasses import dataclass

# Versi rules untuk parser stub. Parser sungguhan memakai versi dari
# analyzer/rules/rules.yaml pada langkah berikutnya.
STUB_RULES_VERSION = "stub-1"

SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
IOC_TYPES = frozenset({"url", "domain", "ip", "email", "sha256"})


@dataclass(frozen=True, slots=True)
class Finding:
    """Satu temuan aturan; rule_id unik per sampel."""

    rule_id: str
    title: str
    severity: str
    evidence: str = ""
    attack: tuple[str, ...] = ()
    recommendation: str = ""


@dataclass(frozen=True, slots=True)
class MetaItem:
    """Satu pasangan metadata dokumen, misalnya penulis atau aplikasi."""

    key: str
    value: str
    label: str = ""
    points: int = 0


@dataclass(frozen=True, slots=True)
class Ioc:
    """Indikator yang diekstrak dari dokumen; selalu disimpan defanged di UI."""

    type: str
    value: str


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Hasil satu sampel. Parser stub mengembalikan hasil kosong."""

    kind: str
    findings: tuple[Finding, ...] = ()
    meta: tuple[MetaItem, ...] = ()
    iocs: tuple[Ioc, ...] = ()
    entries: int = 0
    rules_version: str = STUB_RULES_VERSION

    def __post_init__(self) -> None:
        # Cegah parser kelak menyimpan severity atau tipe IOC yang tidak
        # dikenal model database. Setiap aturan hanya boleh muncul sekali.
        seen: set[str] = set()
        for finding in self.findings:
            if finding.severity not in SEVERITIES:
                raise ValueError(f"Severity tidak dikenal: {finding.severity!r}")
            if finding.rule_id in seen:
                raise ValueError(f"Aturan dihitung ganda: {finding.rule_id!r}")
            seen.add(finding.rule_id)
        for ioc in self.iocs:
            if ioc.type not in IOC_TYPES:
                raise ValueError(f"Tipe IOC tidak dikenal: {ioc.type!r}")
