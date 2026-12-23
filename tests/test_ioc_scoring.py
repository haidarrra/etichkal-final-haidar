"""Tes Langkah A: IOC, defang, dan scoring."""

from __future__ import annotations

from analyzer.ioc import defang, extract_iocs
from analyzer.scoring import calculate_privacy, calculate_risk
from analyzer.types import Finding, MetaItem


class _Rule:
    def __init__(self, points: int, attack: tuple[str, ...] = ()):
        self.points = points
        self.attack = attack


def test_defang_semua_tipe() -> None:
    assert defang("https://evil-lab.example/x", "url") == "hxxps://evil-lab[.]example/x"
    assert defang("evil-lab.example", "domain") == "evil-lab[.]example"
    assert defang("203.0.113.66", "ip") == "203[.]0[.]113[.]66"
    assert defang("billing@evil-lab.example", "email") == "billing[at]evil-lab[.]example"
    assert defang("a" * 64, "sha256") == "a" * 64


def test_extract_ioc_normalisasi_deduplikasi_dan_abaikan_namespace() -> None:
    text = """
    Visit https://evil-lab.example/a and https://evil-lab.example/a
    also http://schemas.openxmlformats.org/officeDocument/2006/relationships
    contact billing@evil-lab.example and BILLING@EVIL-LAB.EXAMPLE
    ip 203.0.113.66 and 999.1.1.1
    hash """ + ("A" * 64) + " " + ("a" * 64) + """
    """
    iocs = extract_iocs(text)
    vals = [(i.type, i.value) for i in iocs]
    # URL + host domain dari URL jahat
    assert ("url", "https://evil-lab.example/a") in vals
    assert ("domain", "evil-lab.example") in vals
    # namespace jinak diabaikan
    assert not any("openxmlformats.org" in v for _, v in vals)
    assert not any("w3.org" in v for _, v in vals)
    # email dinormalisasi unik
    assert vals.count(("email", "billing@evil-lab.example")) == 1
    # ip valid saja
    assert ("ip", "203.0.113.66") in vals
    assert not any(v == "999.1.1.1" for _, v in vals)
    # sha256 dinormalisasi unik
    assert vals.count(("sha256", "a" * 64)) == 1


def test_risk_batas_tingkat() -> None:
    rules = {
        "r24": _Rule(24, ("T1",)),
        "r1": _Rule(1, ("T1b",)),
        "r25": _Rule(25, ("T2",)),
        "r50": _Rule(50, ("T3",)),
        "r75": _Rule(75, ("T4",)),
    }
    def score(points_rules):
        findings = [Finding(rule_id=rid, title=rid, severity="low") for rid in points_rules]
        return calculate_risk(findings, rules=rules)

    assert score(["r24"]).score == 24 and score(["r24"]).level == "low"
    assert score(["r25"]).score == 25 and score(["r25"]).level == "medium"
    assert score(["r24", "r25"]).score == 49 and score(["r24", "r25"]).level == "medium"
    assert score(["r50"]).score == 50 and score(["r50"]).level == "high"
    # 74
    assert score(["r24", "r50"]).score == 74 and score(["r24", "r50"]).level == "high"
    assert score(["r75"]).score == 75 and score(["r75"]).level == "critical"
    # >=25 menambah T1566.001
    assert "T1566.001" in score(["r25"]).attack
    assert "T1566.001" not in score(["r24"]).attack


def test_false_positive_dikecualikan_dan_deduplikasi() -> None:
    rules = {"r40": _Rule(40, ("T1204.002",))}
    findings = [
        Finding(rule_id="r40", title="x", severity="high"),
        Finding(rule_id="r40", title="x2", severity="high"),  # duplikat harus sekali
    ]
    assert calculate_risk(findings, rules=rules).score == 40

    # simulasi FP via dict
    findings_fp = [
        {"rule_id": "r40", "false_positive": True},
        {"rule_id": "r40", "false_positive": False},
    ]
    # yang true dilewati, yang false dihitung
    assert calculate_risk(findings_fp, rules=rules).score == 40

    all_fp = [{"rule_id": "r40", "false_positive": True}]
    assert calculate_risk(all_fp, rules=rules).score == 0


def test_privacy_skor_dari_meta() -> None:
    meta = [
        MetaItem(key="author", value="Budi", label="Penulis", points=10),
        MetaItem(key="last_modified_by", value="Siti", label="Pengubah", points=10),
        MetaItem(key="company", value="PT X", label="Perusahaan", points=15),
        MetaItem(key="app", value="Word 16", label="Aplikasi", points=5),
        MetaItem(key="comments", value="2 komentar", label="Komentar", points=15),
        MetaItem(key="tracked_changes", value="1 ins", label="Tracked", points=20),
        MetaItem(key="gps", value="-6,110", label="GPS", points=30),
    ]
    p = calculate_privacy(meta)
    assert p.score == 100 and p.level == "high"
    # kosong
    p0 = calculate_privacy([])
    assert p0.score == 0 and p0.level == "low"
