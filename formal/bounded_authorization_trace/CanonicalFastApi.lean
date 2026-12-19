import BoundedAuthorizationTrace

/-!
# Canonical Lean-owned FastAPI source generation

The abstract theorem is meaningful about deployed code only if the program
under review is the program described by its model. This module owns one
closed, deterministic source template and compiles typed PythonCore.Stmt
terms into that exact Python byte sequence. No Python AST-to-model inference
is necessary for these *generated* fixtures.

This is a proof about a typed formal command language and an exact string
printer. It does NOT prove CPython parsing, imports, FastAPI dispatch,
authentication provider integrity, or deployed native side-effect behavior.
The runtime acceptance test and exact Git blob comparison are independent
validation of those assumptions, not a formal CPython semantics theorem.

The only source claim this module issues is for a canonical safe model, with
no unrestricted production certification authority.
-/

namespace BoundedAuthorizationTrace.CanonicalFastApi

open PythonCore

/-- Fixed, reviewed program. Source generation takes the model as input. -/
def safe : Stmt :=
  .seq (.ifTenantMismatch .raisePermission) .protectedCall

/-- Regressions that must not receive the safe theorem. -/
def unsafeBeforeCheck : Stmt :=
  .seq .protectedCall (.ifTenantMismatch .raisePermission)

def unsafeBranch : Stmt :=
  .ifFeature (.seq (.ifTenantMismatch .raisePermission) .protectedCall)
    .protectedCall

/-- Deterministic Python indentation, bounded by the fixed input term. -/
def padding (depth : Nat) : String :=
  String.join (List.replicate depth "    ")

/-- Syntax-directed compilation from the typed command language to Python. -/
def renderBody : Stmt → Nat → String
  | .noop, depth => padding depth ++ "pass\n"
  | .raisePermission, depth => padding depth ++ "raise PermissionError()\n"
  | .protectedCall, depth =>
      padding depth ++ "protected_write(requested_tenant)\n"
  | .seq first second, depth =>
      renderBody first depth ++ renderBody second depth
  | .ifTenantMismatch body, depth =>
      padding depth ++ "if requested_tenant != authenticated_tenant:\n"
      ++ renderBody body (depth + 1)
  | .ifFeature yes no, depth =>
      padding depth ++ "if feature_flag:\n"
      ++ renderBody yes (depth + 1)
      ++ padding depth ++ "else:\n"
      ++ renderBody no (depth + 1)

/-- Fixed, explicit imports and environmental binding surface. -/
def header : String :=
  "from typing import Annotated\n"
  ++ "from fastapi import APIRouter, Depends, Path\n"
  ++ "from reviewed_auth import require_authenticated_tenant\n"
  ++ "router = APIRouter()\n"
  ++ "\n"
  ++ "@router.post(\"/protected/{requested_tenant}\")\n"
  ++ "def handle(requested_tenant: Annotated[int, Path(ge=0)], feature_flag: bool, authenticated_tenant: int = Depends(require_authenticated_tenant)):\n"

/-- Exact source bytes, when encoded as UTF-8, are this renderer's output. -/
def renderSource (stmt : Stmt) : String :=
  header ++ renderBody stmt 1

/--
Independent literal reference for the narrow approved safe implementation.
Equality is proved by the pinned Lean kernel, not claimed by a Python script.
-/
def reviewedSafeSource : String :=
  "from typing import Annotated\n"
  ++ "from fastapi import APIRouter, Depends, Path\n"
  ++ "from reviewed_auth import require_authenticated_tenant\n"
  ++ "router = APIRouter()\n"
  ++ "\n"
  ++ "@router.post(\"/protected/{requested_tenant}\")\n"
  ++ "def handle(requested_tenant: Annotated[int, Path(ge=0)], feature_flag: bool, authenticated_tenant: int = Depends(require_authenticated_tenant)):\n"
  ++ "    if requested_tenant != authenticated_tenant:\n"
  ++ "        raise PermissionError()\n"
  ++ "    protected_write(requested_tenant)\n"

/-- Structural equality for the exact canonical safe source string. -/
-- Full byte-string reduction exceeds Lean's default elaborator recursion limit.
-- Increase only this theorem's definitional-equality budget; proof stays kernel checked.
set_option maxRecDepth 8192 in
theorem safe_source_matches_reviewed_literal :
    renderSource safe = reviewedSafeSource := by
  rfl

/-- Safe is a model-level negative unauthorized-effect result. -/
theorem safe_model_result :
    (analyze (Source.lower (PythonCore.lowerUnauthorized safe))).mayEmit = false := by
  decide

/--
For every unauthorized execution in the formal PythonCore semantics of the
source we compile, no protected write event occurs. This theorem uses the
proved semantic simulation, and does not assume the computed result is sound.
-/
theorem safe_no_unauthorized_write
    {ctx : Source.Context} {flag : Bool}
    {trace : List Source.Event} {outcome : Source.Outcome}
    (unauthorized : ctx.requested ≠ ctx.authenticated)
    (execution : PythonCore.Executes ctx flag safe trace outcome) :
    Source.Event.protectedWrite ∉ trace := by
  exact PythonCore.no_unauthorized_write unauthorized safe_model_result execution

theorem unsafe_order_detected :
    (analyze (Source.lower
      (PythonCore.lowerUnauthorized unsafeBeforeCheck))).mayEmit = true := by
  decide

theorem unsafe_branch_detected :
    (analyze (Source.lower
      (PythonCore.lowerUnauthorized unsafeBranch))).mayEmit = true := by
  decide

end BoundedAuthorizationTrace.CanonicalFastApi

/--
Render from the compiled Lean source file, never from an inferred Python AST.
The CLI is for test-only source fixture generation and exact Git-byte comparison.
-/
def main (args : List String) : IO Unit := do
  match args with
  | ["safe"] =>
      IO.print (BoundedAuthorizationTrace.CanonicalFastApi.renderSource
        BoundedAuthorizationTrace.CanonicalFastApi.safe)
  | ["unsafe"] =>
      IO.print (BoundedAuthorizationTrace.CanonicalFastApi.renderSource
        BoundedAuthorizationTrace.CanonicalFastApi.unsafeBeforeCheck)
  | ["branch"] =>
      IO.print (BoundedAuthorizationTrace.CanonicalFastApi.renderSource
        BoundedAuthorizationTrace.CanonicalFastApi.unsafeBranch)
  | _ =>
      throw (IO.userError "expected exactly one of: safe, unsafe, branch")
