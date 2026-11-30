"""描述驱动：description.txt 必须真的进入假设提示与种子，而不是只写在文档里。"""
from __future__ import annotations

import inspect
import json

from agent.discovery import agents

C_SRC = "int f(const char *p){ memcpy(d, p, 4); return 0; }" + chr(10)


def test_llm_analyze_prompt_carries_description(monkeypatch, tmp_path):
    src = tmp_path / "a.c"
    src.write_text(C_SRC, encoding="utf-8")
    captured = {}

    def fake_post(prompt, cfg, timeout):
        captured["prompt"] = json.loads(prompt)
        return {"hypothesis": "长度未校验导致越界写", "confidence": 0.6,
                "citations": ["a.c:1"]}

    monkeypatch.setattr(agents, "_llm_config", lambda: {"ok": True})
    monkeypatch.setattr(agents, "_llm_post", fake_post)
    monkeypatch.setattr(agents, "_citations_valid", lambda c, r: True)

    out = agents.llm_analyze({"id": "a.c:1:memcpy", "file": "a.c", "line": 1,
                              "function": "f", "callee": "memcpy"},
                             tmp_path, description="目标是一个键值解析器，长度字段来自输入")
    assert out is not None
    assert "键值解析器" in captured["prompt"]["task_description"]
    assert out["description_used"] is True


def test_heuristic_fallback_records_description_used(tmp_path):
    src = tmp_path / "a.c"
    src.write_text(C_SRC, encoding="utf-8")
    out = agents.analyze_site({"id": "a.c:1:memcpy", "file": "a.c", "line": 1,
                               "function": "f", "callee": "memcpy"},
                              tmp_path, use_llm=False,
                              description="任务描述")
    assert out["description_used"] is True


def test_campaign_reads_description_file():
    """campaign 必须从 target/description.txt 取描述并传给分析。"""
    from agent.discovery import campaign
    src = inspect.getsource(campaign.run)
    assert "description.txt" in src, "campaign 没有读取 description.txt"
    assert "description=description" in src, "description 没有传给分析"
