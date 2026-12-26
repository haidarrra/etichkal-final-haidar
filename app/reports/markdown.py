"""Laporan Markdown untuk satu sampel (Langkah D)."""

from __future__ import annotations

from datetime import datetime, timezone

from analyzer.ioc import defang
from analyzer.scoring import calculate_privacy, calculate_risk


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_markdown_report(sample, findings: list, iocs: list, *, watchlist_hit: bool = False) -> str:
    risk = calculate_risk(findings, watchlist_hit=watchlist_hit)
    privacy = calculate_privacy(sample.meta or [])
    lines: list[str] = []
    lines.append(f"# Laporan Analisis DocSentinel")
    lines.append("")
    lines.append("## Ringkasan berkas")
    lines.append(f"- Nama: {sample.original_name}")
    lines.append(f"- SHA-256: `{sample.sha256}`")
    lines.append(f"- Jenis: {sample.detected_kind or '-'}")
    lines.append(f"- Waktu laporan: {_utc_now()}")
    lines.append("")
    lines.append("## Skor")
    lines.append(f"- Risiko: **{risk.score} ({risk.level})**")
    lines.append(f"- Privasi: **{privacy.score} ({privacy.level})**")
    lines.append(f"- Teknik ATT&CK: {', '.join(risk.attack) if risk.attack else '-'}")
    lines.append("")

    lines.append("## Temuan (terurut severity)")
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(findings, key=lambda f: (sev_order.get(getattr(f, 'severity', 'info'), 9), getattr(f, 'rule_id', '')))
    if not ordered:
        lines.append("- Tidak ada temuan.")
    else:
        lines.append("| Severity | Rule | Judul | ATT&CK | Status | Rekomendasi |")
        lines.append("|---|---|---|---|---|---|")
        for f in ordered:
            attack = ", ".join(getattr(f, "attack", None) or [])
            status = "false-positive" if getattr(f, "false_positive", False) else "aktif"
            rec = (getattr(f, "recommendation", "") or "").replace("\n", " ")
            title = (getattr(f, "title", "") or "").replace("|", "/")
            lines.append(f"| {f.severity} | `{f.rule_id}` | {title} | {attack or '-'} | {status} | {rec or '-'} |")
    lines.append("")

    lines.append("## IOC (defanged)")
    if not iocs:
        lines.append("- Tidak ada IOC.")
    else:
        lines.append("| Tipe | Nilai (defanged) |")
        lines.append("|---|---|")
        for i in iocs:
            t = getattr(i, "type", "")
            v = getattr(i, "value", "")
            lines.append(f"| {t} | `{defang(v, t)}` |")
    lines.append("")

    lines.append("## Metadata / privasi")
    meta = sample.meta or []
    if not meta:
        lines.append("- Tidak ada metadata.")
    else:
        for m in meta:
            label = m.get("label") or m.get("key")
            lines.append(f"- {label}: {m.get('value')} (poin: {m.get('points', 0)})")
    lines.append("")

    lines.append("## Batasan analisis")
    lines.append("- Analisis bersifat **statis**: dokumen tidak pernah dibuka, dirender, atau dieksekusi.")
    lines.append("- IOC tidak pernah dihubungi; nilai ditampilkan defanged.")
    lines.append("- Hasil dapat mengandung false positive/false negative; verifikasi manual tetap diperlukan.")
    lines.append("")
    return "\n".join(lines)
