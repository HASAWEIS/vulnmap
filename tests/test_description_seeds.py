"""描述 → 早期种子：字面量、数字边界（N-1/N/N+1）、去重与上限。"""
from __future__ import annotations

from agent.discovery.agents import description_seeds


def _origins(seeds):
    return [s["origin"] for s in seeds]


def test_empty_description_yields_nothing():
    assert description_seeds("") == []
    assert description_seeds("   ") == []


def test_literal_becomes_seed():
    seeds = description_seeds('魔数是 "RIFF"，长度字段在前')
    assert any(s["data"] == b"RIFF" for s in seeds)
    assert any("literal:RIFF" in o for o in _origins(seeds))


def test_number_generates_boundary_values_in_three_encodings():
    seeds = description_seeds("单标签超过 63 时越界")
    datas = {s["data"] for s in seeds}
    for v in (62, 63, 64):
        assert str(v).encode() in datas, v
        assert v.to_bytes(4, "little") in datas, v
        assert v.to_bytes(4, "big") in datas, v


def test_identifiers_become_seeds():
    seeds = description_seeds("parse_record 的 len 字段未校验")
    datas = {s["data"] for s in seeds}
    assert b"parse_record" in datas


def test_dedup_and_limit():
    seeds = description_seeds("63 63 63 \"RIFF\" \"RIFF\"", limit=5)
    assert len(seeds) <= 5
    assert len({s["sha256"] for s in seeds}) == len(seeds)


def test_campaign_summary_records_seed_origins():
    """campaign 必须把描述种子与假设种子分开计数。"""
    import inspect
    from agent.discovery import campaign
    src = inspect.getsource(campaign.run)
    assert "description_seeds(" in src
    assert "seeds_by_origin" in src
