"""Tes Langkah B: watchlist, korelasi, ekspor STIX."""

from __future__ import annotations

import pytest

from analyzer.scoring import matches_watchlist
from app.intel.export import build_stix_bundle, collect_hub_rows
from app.intel.watchlist import ensure_seed_watchlist, recalculate_all_scores
from app.models import Finding, Ioc as IocRow, Sample, SampleIoc


@pytest.fixture()
def db_session(app):
    with app.state.sessionmaker() as db:
        yield db


def test_subdomain_match_dan_ip_email_persis() -> None:
    assert matches_watchlist("domain", "foo.evil-lab.example", "domain", "evil-lab.example") is True
    assert matches_watchlist("domain", "evil-lab.example", "domain", "evil-lab.example") is True
    assert matches_watchlist("domain", "notevil-lab.example", "domain", "evil-lab.example") is False
    assert matches_watchlist("ip", "203.0.113.66", "ip", "203.0.113.66") is True
    assert matches_watchlist("ip", "203.0.113.67", "ip", "203.0.113.66") is False
    assert matches_watchlist("email", "billing@evil-lab.example", "email", "billing@evil-lab.example") is True
    assert matches_watchlist("email", "other@evil-lab.example", "email", "billing@evil-lab.example") is False


def test_watchlist_ubah_skor_sampel(db_session) -> None:
    # siapkan sample + temuan + IOC domain
    sample = Sample(sha256="a" * 64, original_name="t2.pdf", stored_name="t2.bin", size_bytes=10, detected_kind="pdf")
    db_session.add(sample)
    db_session.flush()
    db_session.add(Finding(sample_id=sample.id, rule_id="pdf.openaction", title="x", severity="medium", evidence="", attack=[], recommendation=""))
    db_session.add(Finding(sample_id=sample.id, rule_id="pdf.js", title="y", severity="high", evidence="", attack=[], recommendation=""))
    ioc = IocRow(type="domain", value="evil-lab.example")
    db_session.add(ioc)
    db_session.flush()
    db_session.add(SampleIoc(sample_id=sample.id, ioc_id=ioc.id))
    db_session.commit()

    # seed watchlist (evil-lab.example) -> hitung ulang
    ensure_seed_watchlist(db_session)
    changed = recalculate_all_scores(db_session)
    db_session.commit()
    db_session.refresh(sample)
    # 15 (openaction) + 25 (js) + 30 (watchlist) = 70
    assert sample.risk_score == 70
    assert changed >= 0


def test_cluster_dua_sampel_domain_sama(db_session) -> None:
    ensure_seed_watchlist(db_session)
    s1 = Sample(sha256="b" * 64, original_name="t2.pdf", stored_name="t2b.bin", size_bytes=10, detected_kind="pdf")
    s2 = Sample(sha256="c" * 64, original_name="t3.docx", stored_name="t3.bin", size_bytes=10, detected_kind="docx")
    db_session.add_all([s1, s2])
    db_session.flush()
    ioc = IocRow(type="domain", value="evil-lab.example")
    db_session.add(ioc)
    db_session.flush()
    db_session.add_all([SampleIoc(sample_id=s1.id, ioc_id=ioc.id), SampleIoc(sample_id=s2.id, ioc_id=ioc.id)])
    db_session.commit()

    rows = collect_hub_rows(db_session)
    row = next(r for r in rows if r["value"] == "evil-lab.example" and r["type"] == "domain")
    assert row["sample_count"] == 2
    assert row["cluster"] is True
    assert row["watchlist_hit"] is True


def test_stix_bundle_field_wajib() -> None:
    bundle = build_stix_bundle([
        {"type": "domain", "value": "evil-lab.example"},
        {"type": "ip", "value": "203.0.113.66"},
        {"type": "email", "value": "billing@evil-lab.example"},
        {"type": "url", "value": "https://evil-lab.example/x"},
        {"type": "sha256", "value": "a" * 64},
    ])
    assert bundle["type"] == "bundle"
    assert isinstance(bundle["id"], str) and bundle["id"].startswith("bundle--")
    objs = bundle["objects"]
    assert len(objs) == 5
    for obj in objs:
        assert obj["type"] == "indicator"
        assert obj["spec_version"] == "2.1"
        assert obj["id"].startswith("indicator--")
        assert obj["pattern_type"] == "stix"
        assert "pattern" in obj and obj["pattern"]
        assert "created" in obj and "modified" in obj and "valid_from" in obj
