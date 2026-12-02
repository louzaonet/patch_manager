"""1.4.5: risk briefing consistent with the risk table (class counts, inventory
priority, 'critical findings' heading, security updates without a notice)."""

from __future__ import annotations

from dataclasses import replace

from app.agents import nodes
from app.agents.state import ActionType, AgentState, HostInfo
from app.tools.risk_scorer import RiskScorer


def _host(name: str, score: float, **kw) -> HostInfo:
    return replace(HostInfo(hostname=name, ip="x", os_group="ubuntu_servers"), risk_score=score, **kw)


def test_inventory_priority_factor_is_not_the_class():
    h = HostInfo(hostname="Bluma", ip="x", os_group="ubuntu_servers", criticality="high")
    factors = RiskScorer().score_host(h).risk_factors
    assert "Inventory priority high (15% of the score; not the risk class)" in factors
    assert not any("criticality" in f for f in factors)


def test_class_section_counts():
    hosts = [_host("A", 53.0), _host("B", 45.5), _host("C", 21.4), _host("D", 2.2)]
    text = nodes._class_section(hosts)
    assert "4 hosts: CRITICAL 0, HIGH 0, MEDIUM 2, LOW 2" in text
    assert "MEDIUM (2): A, B" in text and "LOW (2): C, D" in text
    assert "CRITICAL (" not in text  # empty classes are not listed


def test_findings_heading():
    calm = [_host("A", 45.5), _host("B", 21.4)]
    assert "Points to watch" in nodes._findings_heading(calm)
    assert "do not write 'critical'" in nodes._findings_heading(calm)
    for urgent in ([_host("A", 61.0)], [_host("A", 2.2, kev_unfixed_cves=["CVE-2026-3909"])],
                   [_host("A", 80.0, kev_cves=["CVE-2026-1"])]):
        assert nodes._findings_heading(urgent).startswith("critical findings")


async def test_briefing_prompt(fake_llm):
    fake = fake_llm()
    hosts = [_host("Logan", 45.5, security_count=17, security_without_notice=["util-linux", "mount"]),
             _host("Bluma", 21.4, criticality="high")]
    state = AgentState(action=ActionType.ANALYZE_RISK, all_hosts=hosts)
    await nodes.generate_briefing(state)
    prompt = fake.prompts["generate_briefing"][0]
    assert "2 hosts: CRITICAL 0, HIGH 0, MEDIUM 1, LOW 1" in prompt
    assert "SECURITY UPDATES WITHOUT A NOTICE YET: 2 pending" in prompt
    assert "a section titled 'Points to watch'" in prompt
    assert "critical findings (if any)" not in prompt


async def test_briefing_prompt_no_notice_section_when_none(fake_llm):
    fake = fake_llm()
    state = AgentState(action=ActionType.ANALYZE_RISK, all_hosts=[_host("A", 45.5)])
    await nodes.generate_briefing(state)
    assert "WITHOUT A NOTICE YET" not in fake.prompts["generate_briefing"][0]
