"""
Agent state: the typed object that flows through the LangGraph nodes.

Nodes receive the current AgentState and return a dict with only the fields
they change. LangGraph merges those updates into the state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ActionType(StrEnum):
    """What the user asked for."""

    ANALYZE_RISK = "analyze_risk"
    CHECK_UPDATES = "check_updates"
    APPLY_PATCHES = "apply_patches"  # builds a plan; execution needs approval
    GENERATE_REPORT = "generate_report"
    ASK_QUESTION = "ask_question"
    STATUS = "status"
    PACKAGE_QUERY = "package_query"  # installed version of a package per host (read-only)
    CAPABILITY = "capability"  # a playbook declared by a manifest (app/services/capabilities.py)


OS_GROUPS: tuple[str, ...] = ("ubuntu_servers", "rocky_servers", "macos_servers", "windows_servers")


@dataclass
class HostInfo:
    """One managed host, merged from the inventory and its latest update report."""

    hostname: str
    ip: str
    os_group: str  # one of OS_GROUPS
    criticality: str = "medium"  # inventory var patch_criticality: high | medium | low

    # From the per-host report written by check_updates.yml
    report_found: bool = False
    report_age_hours: float | None = None
    os_name: str = ""
    update_count: int = 0
    security_count: int = 0
    pending_updates: list[str] = field(default_factory=list)
    security_updates: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    # Ubuntu: CVE data from Canonical's USN OVAL (check_updates.yml)
    cve_source: str = ""               # "ubuntu-usn-oval"; empty = no CVE data for this host
    cve_data_at: str = ""              # when Canonical generated that data
    cve_note: str = ""                 # why there is no data, or why it is not fresh
    cve_priority: dict[str, str] = field(default_factory=dict)   # CVE -> Ubuntu priority
    cve_pro_only_ids: list[str] = field(default_factory=list)    # fixed only with Ubuntu Pro
    security_without_notice: list[str] = field(default_factory=list)
    kernel_not_covered: bool = False
    # Package CVEs with no fix yet (CVE OVAL): listed apart, never in the risk score
    unfixed_counts: dict[str, int] = field(default_factory=dict)       # priority -> count
    unfixed_top: list[dict[str, Any]] = field(default_factory=list)    # critical and high
    unfixed_ids: list[str] = field(default_factory=list)               # all, for the KEV check
    unfixed_note: str = ""
    # Next Ubuntu release do-release-upgrade offers ("26.04.1 LTS"), not scored
    release_upgrade_to: str = ""
    release_check_note: str = ""
    security_check_note: str = ""      # the -security simulation failed: apt list pockets used
    reboot_required: bool = False
    # patch_may_be_offline hosts found off by the last check (offline_probe.yml):
    # the report keeps the data of the last time the host was on.
    offline: bool = False
    offline_age_hours: float | None = None   # since that check
    last_patch_status: str = ""
    last_patch_at: str = ""

    # Filled by enrichment and scoring
    cve_matches: list[dict[str, Any]] = field(default_factory=list)
    kev_cves: list[str] = field(default_factory=list)
    kev_pro_only_cves: list[str] = field(default_factory=list)
    kev_unfixed_cves: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_factors: list[str] = field(default_factory=list)

    @property
    def data_stale(self) -> bool:
        from app.config import get_settings

        if not self.report_found or self.report_age_hours is None:
            return True
        if self.offline_expected:
            return False
        return self.report_age_hours > get_settings().report_max_age_hours

    @property
    def offline_expected(self) -> bool:
        """Off at a recent check, as its inventory allows: old data, but not
        a missed check."""
        from app.config import get_settings

        return (self.offline and self.offline_age_hours is not None
                and self.offline_age_hours <= get_settings().report_max_age_hours)


@dataclass
class PatchPhase:
    """
    Hosts of a plan grouped by risk level. Informational: an approved plan
    runs as ONE Semaphore task over the whole scope, with the same options
    for every host. The groups tell the approver what is urgent.
    """

    phase_number: int = 0
    description: str = ""
    hosts: list[str] = field(default_factory=list)
    priority: str = "normal"  # critical, high, normal, low


@dataclass
class PatchPlan:
    """Prioritised plan. Only executed after explicit approval."""

    phases: list[PatchPhase] = field(default_factory=list)
    total_hosts: int = 0
    critical_count: int = 0
    high_count: int = 0
    estimated_duration_minutes: int = 0
    limit: str | None = None
    security_only: bool = False
    dry_run: bool = False
    no_reboot: bool = False


@dataclass
class AgentState:
    """State shared by all graph nodes."""

    # ─── Request ────────────────────────────────────────────────────────
    user_message: str = ""
    requested_by: str = "unknown"
    source: str = "web"  # web, api, slack, teams
    # Set by quick-action endpoints to skip LLM intent classification.
    forced_action: ActionType | None = None
    action: ActionType = ActionType.ASK_QUESTION
    target_hosts: str | None = None  # validated Ansible --limit expression
    # The target that was asked for, when it failed validation and was dropped.
    rejected_target: str | None = None
    options: dict[str, Any] = field(default_factory=dict)
    # Package question: name or glob, and whether to run a live query.
    package_name: str = ""
    package_live: bool = False
    # Capability request: manifest name, raw params (validated by the node)
    # and whether to run it now or answer from its last reports.
    capability_name: str = ""
    capability_params: dict[str, Any] = field(default_factory=dict)
    capability_run: bool = False

    # ─── Inventory ──────────────────────────────────────────────────────
    inventory: dict[str, list[HostInfo]] = field(default_factory=dict)
    all_hosts: list[HostInfo] = field(default_factory=list)
    known_groups: list[str] = field(default_factory=list)
    group_members: dict[str, list[str]] = field(default_factory=dict)

    # ─── CVE context ────────────────────────────────────────────────────
    cve_data: list[dict[str, Any]] = field(default_factory=list)  # CVEs matched to hosts
    cve_context: list[dict[str, Any]] = field(default_factory=list)  # recent CVEs per OS family

    # ─── Planning and status ────────────────────────────────────────────
    patch_plan: PatchPlan | None = None
    plan_id: str | None = None
    plan_refused: str = ""  # why build_patch_plan did not create a plan
    capability_plan: dict[str, Any] | None = None  # summary of a capability plan
    recent_tasks: list[dict[str, Any]] = field(default_factory=list)

    # ─── Output ─────────────────────────────────────────────────────────
    briefing: str = ""
    ai_response: str = ""
    messages: list[dict[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
