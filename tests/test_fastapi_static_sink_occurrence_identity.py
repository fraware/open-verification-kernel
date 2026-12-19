from __future__ import annotations

from ovk.compilers.authorization.material_loader import AuthMaterials
from ovk.compilers.authorization.protected_effect_fastapi_dependency import (
    FastApiDependencyEffectExtractor,
    FastApiDependencyEffectProfile,
)


PROFILE = FastApiDependencyEffectProfile(
    sink_effects={"session.delete": "user.delete"},
    sink_static_resources={"session.delete": "user_record"},
    principal_parameter="$authenticated_user",
)


def _compile(source: str):
    materials = AuthMaterials(
        base_files={"app.py": source},
        head_files={"app.py": source},
        repo="example/users",
        base_revision="base",
        head_revision="head",
    )
    return FastApiDependencyEffectExtractor().compile(materials, PROFILE)


def test_static_sink_occurrences_are_distinct_and_line_stable() -> None:
    source = """
from fastapi import FastAPI

app = FastAPI()


@app.delete("/me")
def delete_me(current_user):
    session.delete(current_user)


@app.delete("/{user_id}")
def delete_user(user_id: str, user):
    session.delete(user)
""".strip()
    shifted_source = "# unrelated line shift\n\n" + source

    base_ir = _compile(source)
    shifted_ir = _compile(shifted_source)

    assert len(base_ir.protected_effects) == 2
    assert len(base_ir.paths) == 2

    base_by_entrypoint = {
        path.entrypoint: path.protected_effect_ids[0]
        for path in base_ir.paths
    }
    shifted_by_entrypoint = {
        path.entrypoint: path.protected_effect_ids[0]
        for path in shifted_ir.paths
    }

    assert set(base_by_entrypoint) == {"DELETE /me", "DELETE /{user_id}"}
    assert len(set(base_by_entrypoint.values())) == 2
    assert shifted_by_entrypoint == base_by_entrypoint
