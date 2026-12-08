import Lean
import SatsHedgeZero

/-!
Audit logical declarations in the project namespace, including definitions and
generated proof helpers. Traverse dependencies in Lean's checked environment.
The allowlist consists of Lean's standard logical axioms. A project-specific
axiom, a proof placeholder, or a native evaluation axiom fails this command.
Lean 4.19 emits unsafe `_cstage1`/`_cstage2` copies for compiled execution.
Those copies are excluded; Lean prevents safe proofs from depending on them.
The accompanying source scan rejects every explicit `unsafe` declaration.
-/

open Lean Elab Command

run_cmd do
  let env ← getEnv
  let names := env.constants.fold (fun acc name _ =>
    if (`SatsHedgeZero).isPrefixOf name then acc.push name else acc) (#[] : Array Name)
  if names.isEmpty then
    throwError "No SatsHedgeZero declarations were imported"
  let allowed : Array Name := #[`propext, `Quot.sound, `Classical.choice]
  let mut theoremCount := 0
  let mut auditedCount := 0
  let mut compilerCopyCount := 0
  for name in names.qsort Name.lt do
    let some info := env.find? name | throwError "Missing declaration {name}"
    let isCompilerCopy := match name with
      | .str _ "_cstage1" | .str _ "_cstage2" => true
      | _ => false
    if info.isUnsafe && isCompilerCopy then
      compilerCopyCount := compilerCopyCount + 1
      continue
    if info.isUnsafe then
      throwError "Unsafe project declaration: {name}"
    match info with
    | .axiomInfo _ => throwError "Project axiom declaration: {name}"
    | .defnInfo value =>
      if value.safety != .safe then
        throwError "Partial or unsafe project definition: {name}"
    | _ => pure ()
    let axioms ← collectAxioms name
    for axiomName in axioms do
      unless allowed.contains axiomName do
        throwError "Disallowed axiom {axiomName} in {name}"
    auditedCount := auditedCount + 1
    if info.isTheorem then
      theoremCount := theoremCount + 1
      let row := Json.mkObj [
        ("declaration", toJson name.toString),
        ("axioms", toJson ((axioms.qsort Name.lt).map Name.toString))]
      logInfo m!"SHZ_THEOREM {row.compress}"
  logInfo m!"SHZ_AUDIT declarations={auditedCount} theorems={theoremCount} compilerCopies={compilerCopyCount}"
