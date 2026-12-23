"""Skema database dan relasi penting."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models import (
    AuditLog,
    Finding,
    Ioc,
    Job,
    Sample,
    SampleIoc,
    User,
    WatchlistEntry,
)


def test_relasi_sample_dan_cascade(app):
    with app.state.sessionmaker() as db:
        user = db.scalar(select(User).where(User.username == "analis"))
        assert user is not None

        sample = Sample(
            sha256="a" * 64,
            original_name="contoh.pdf",
            stored_name="acak-001.pdf",
            size_bytes=1024,
            detected_kind="PDF",
            rules_version="uji-1",
            uploaded_by_id=user.id,
        )
        db.add(sample)
        db.flush()

        finding = Finding(
            sample_id=sample.id,
            rule_id="pdf.js",
            title="JavaScript tertanam",
            severity="high",
            evidence="/JS (app.alert)",
            attack=["T1204.002"],
            recommendation="Hapus JavaScript.",
            rules_version="uji-1",
        )
        job = Job(sample_id=sample.id, status="queued")
        ioc = Ioc(type="domain", value="evil-lab.example")
        db.add_all([finding, job, ioc])
        db.flush()

        db.add_all(
            [
                SampleIoc(sample_id=sample.id, ioc_id=ioc.id),
                WatchlistEntry(
                    type="domain", value="evil-lab.example", label="Contoh lab"
                ),
                AuditLog(action="uji.model", detail={"sumber": "pytest"}),
            ]
        )
        db.commit()

        sample_id = sample.id
        ioc_id = ioc.id

    with app.state.sessionmaker() as db:
        tersimpan = db.get(Sample, sample_id)
        assert tersimpan is not None
        assert [item.rule_id for item in tersimpan.findings] == ["pdf.js"]
        assert tersimpan.findings[0].attack == ["T1204.002"]
        assert len(tersimpan.jobs) == 1
        assert tersimpan.ioc_links[0].ioc.value == "evil-lab.example"
        assert db.scalar(select(WatchlistEntry.label)) == "Contoh lab"

        # Hapus sampel: temuan, job, dan tautan IOC ikut terhapus.
        db.delete(tersimpan)
        db.commit()

        assert db.scalar(select(func.count()).select_from(Finding)) == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0
        assert db.scalar(select(func.count()).select_from(SampleIoc)) == 0
        # IOC tetap ada untuk korelasi antarsampel.
        assert db.get(Ioc, ioc_id) is not None


def test_role_di_luar_daftar_ditolak(app):
    with app.state.sessionmaker() as db:
        db.add(User(username="root", password_hash="bukan-hash", role="root"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
