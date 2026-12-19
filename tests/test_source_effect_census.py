"""Independent configured-sensitive-call census, not source-program soundness."""

from __future__ import annotations

from ovk.compilers.authorization.material_loader import materials_from_pair
from ovk.compilers.authorization.protected_effect_fastapi_dependency import (
    FastApiDependencyEffectExtractor,
    FastApiDependencyEffectProfile,
)
from ovk.core.source_effect_census import compare_configured_effect_census


PROFILE = FastApiDependencyEffectProfile(
    sink_effects={"svc.get": "workspace.agent.read"},
    sink_identity_args={"svc.get": 0},
    sink_scope_keywords={"svc.get": "workspace_id"},
    sink_missing_scope_unconstrained=frozenset({"svc.get"}),
    dependency_guard_resources={"require_workspace_member": "workspace_id"},
    dependency_guard_effects={"require_workspace_member": ("workspace.agent.read",)},
)

SOURCE = """from fastapi import Depends, FastAPI
app = FastAPI()

@app.get("/workspaces/{workspace_id}/agents/{agent_id}")
async def get_agent(workspace_id: str, agent_id: str, user = Depends(require_workspace_member)):
    svc = AgentService()
    agent = await svc.get(agent_id, workspace_id=workspace_id)
    return agent
"""


def _ir(source: str = SOURCE):
    materials = materials_from_pair(
        path="routes.py",
        base_source=source,
        head_source=source,
        repo="external/example",
        base_revision="a" * 40,
        head_revision="b" * 40,
    )
    return FastApiDependencyEffectExtractor().compile(materials, PROFILE)


def test_one_exact_direct_synthetic_sink_is_consistent_with_compiled_ir() -> None:
    ir = _ir()
    result = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": SOURCE},
        sink_effects=PROFILE.sink_effects,
    )
    assert result.status == "matched", result.to_dict()
    assert result.modeled_effects == 1
    assert result.observed_calls == 1
    assert result.to_dict()["complete_python_runtime_semantics_proved"] is False
    assert result.to_dict()["authorization_property_proved_by_census"] is False


def test_omitted_direct_call_is_a_mismatch_not_a_safe_verdict() -> None:
    ir = _ir()
    additional_source = """from fastapi import FastAPI
app = FastAPI()
@app.post("/admin")
def admin():
    svc.get("private-record")
"""
    result = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": SOURCE, "unmodeled.py": additional_source},
        sink_effects=PROFILE.sink_effects,
    )
    assert result.status == "mismatch"
    assert result.unmatched_source_calls == (
        "unmodeled.py:5:workspace.agent.read",
    )
    assert "configured_source_sink_omitted_from_ir" in result.reasons


def test_sink_value_alias_and_dynamic_dispatch_remain_unresolved() -> None:
    ir = _ir()
    alias_source = SOURCE.replace(
        "agent = await svc.get(agent_id, workspace_id=workspace_id)",
        "callback = svc.get\n    agent = await callback(agent_id, workspace_id=workspace_id)",
    )
    alias = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": alias_source},
        sink_effects=PROFILE.sink_effects,
    )
    assert alias.status == "mismatch"
    assert any("noncall_sink_reference" in reason for reason in alias.reasons)

    dynamic = SOURCE + '\nresolved = getattr(svc, "get")\n'
    result = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": dynamic},
        sink_effects=PROFILE.sink_effects,
    )
    assert result.status == "unresolved", result.to_dict()
    assert any("dynamic_python_dispatch" in item for item in result.reasons)


def test_parsing_failure_and_out_of_route_sink_are_not_qualified() -> None:
    ir = _ir()
    bad = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": SOURCE, "unparsed.py": "def broken(\n"},
        sink_effects=PROFILE.sink_effects,
    )
    assert bad.status == "unresolved"
    extra = SOURCE + "\ndef helper():\n    svc.get('other')\n"
    out_of_scope = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": extra},
        sink_effects=PROFILE.sink_effects,
    )
    assert out_of_scope.status == "mismatch"
    assert any("sink_outside_literal_route" in r for r in out_of_scope.reasons)


def test_empty_sink_profile_and_duplicate_same_line_do_not_qualify() -> None:
    ir = _ir()
    absent = compare_configured_effect_census(
        ir=ir, source_files={"routes.py": SOURCE}, sink_effects={},
    )
    assert absent.status == "unresolved"
    duplicate = SOURCE.replace(
        "agent = await svc.get(agent_id, workspace_id=workspace_id)",
        "agent = await svc.get(agent_id, workspace_id=workspace_id); "
        "await svc.get(agent_id, workspace_id=workspace_id)",
    )
    ambiguous = compare_configured_effect_census(
        ir=ir, source_files={"routes.py": duplicate}, sink_effects=PROFILE.sink_effects,
    )
    assert ambiguous.status in {"unresolved", "mismatch"}
    assert any("ambiguous_duplicate_effect_occurrence" in r for r in ambiguous.reasons)


def test_source_route_method_change_without_updated_ir_is_not_matched() -> None:
    ir = _ir()
    changed = SOURCE.replace('@app.get("/workspaces/', '@app.post("/workspaces/')
    assert changed != SOURCE
    result = compare_configured_effect_census(
        ir=ir,
        source_files={"routes.py": changed},
        sink_effects=PROFILE.sink_effects,
    )
    assert result.status == "unresolved", result.to_dict()
    assert any("source_route_not_represented_in_ir" in reason for reason in result.reasons)
