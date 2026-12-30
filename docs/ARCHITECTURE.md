# code-probatio Architecture

`code-probatio` pairs a zero-dependency Python 3.10+ package with a Pure Safe Rust worker (`#![forbid(unsafe_code)]`, zero external crates). Both backends produce identical canonical JSON payloads and identical 64-hex SHA-256 receipts.

## System Topology

```text
+-----------------------------------------------------------------------+
|                           Entry Surfaces                              |
|  CLI: code-probatio (7 commands)  |  MCP: code-probatio-mcp (7 tools) |
|  Decorators: @invariant_contract, @rule_contract (contracts.py)       |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|                   Fail-Closed Input Firewall                          |
|  MAX_STDIN_BYTES = 4,194,304 (4 MiB) | MAX_AST_DEPTH = 64             |
|  Rejects NUL bytes and Unicode BiDi controls before AST parsing       |
+-----------------------------------------------------------------------+
                                   |
        +--------------------------+--------------------------+
        |                          |                          |
        v                          v                          v
+----------------+        +-----------------+        +------------------+
| GREEN          |        | BLUE-1          |        | BLUE-2           |
| wp_probatio.py |        | mayo_mut.py     |        | epistemic_ladder |
| WP + Certs     |        | Exact Fraction  |        | Tarjan SCC Gate  |
+----------------+        +-----------------+        +------------------+
        |                          |                          |
        +--------------------------+--------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|            Unified Pipeline and Monochrome Report Renderer            |
|  certify_pipeline() -> render_report() (#000000 / #FFFFFF ASCII/SVG)  |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|                 Pure Safe Rust Bridge (rust_bridge.py)                |
|  code-probatio-worker (stdio, shell=False) <-> --no-rust fallback     |
+-----------------------------------------------------------------------+
```

## Module Responsibilities

### Boundary and Core (`contracts.py`, `rust_bridge.py`, `ast_core.py`)

- `contracts.py` defines the 4 MiB byte cap, BiDi/NUL filters, canonical JSON serializer, SHA-256 receipt sealer, and contract decorators.
- `rust_bridge.py` invokes `code-probatio-worker` with `shell=False`, bounded pipes, and explicit timeouts.
- `ast_core.py` parses arithmetic and boolean formulas, enforces `MAX_AST_DEPTH = 64`, evaluates `int64`, `uint64`, and `bigint` semantics, and builds deterministic boundary grids.

### GREEN Anchor (`wp_probatio.py` and `rust/src/wp_engine.rs`)

- Computes modular Dijkstra weakest-precondition obligations (`VC_MAIN` plus four total-correctness obligations per `while` loop).
- Checks signed `int64` (`[-2^63, 2^63 - 1]`) and unsigned `uint64` (`[0, 2^64 - 1]`) overflow and division-by-zero safety on every subexpression.
- Synthesizes Curry-Howard proof certificates on `WHITE` and concrete counterexample vectors `x*` on `BLACK`.
- `check_certificate()` rejects unsound proof holes (`sorry`, `admit`, `axiom`), checks `wp_sha256`, and re-discharges every obligation.

### BLUE-1 Prover (`mayo_mut.py` and `rust/src/mayo_engine.rs`)

- Generates deterministic relational (`<`, `<=`, `>`, `>=`, `==`, `!=`) and off-by-one (`+`, `-`, `c - 1`, `c + 1`) critical mutants up to `mutant_budget`.
- Executes mutants under an interpreter `step_cap` so non-terminating loop mutants halt cleanly.
- Searches the boundary lattice for a distinguishing witness `x_witness` on surviving mutants and prunes equivalent mutants with zero witnesses.
- Computes exact rational severity `SEV(T, Delta_C)` using `fractions.Fraction` in Python and GCD-reduced integer pairs in Rust.

### BLUE-2 Gate (`epistemic_ladder.py` and `rust/src/ladder_engine.rs`)

- Assigns intrinsic rungs (`R0_HEARSAY` through `R4_DEDUCTIVE_PROOF`) strictly from machine-verifiable evidence records.
- Blocks docstring or manifest self-claims that lack matching test, Mayo severity, or WP proof receipts.
- Runs Tarjan SCC detection, clamping recursive cycles without termination proofs to `R2_EMPIRICAL_TEST` or lower.
- Propagates weakest-link rungs across unguarded edges and reconstructs the shortest failing call chain (`caller [R_high] -> unguarded_callee [R_low]`).

### Pipeline and Renderer (`pipeline.py`, `report.py`, `cli.py`, `mcp_server.py`)

- `pipeline.py` runs `prove_wp`, `check_certificate`, `prove_severity`, and `audit_ladder`, injecting live proof digests into the focal call-graph node.
- `report.py` renders deterministic ASCII, SVG, and HTML certificates using only `#000000` and `#FFFFFF`.
- `cli.py` exposes seven subcommands supporting `--json` and `--no-rust`.
- `mcp_server.py` exposes seven JSON-RPC 2.0 tools over stdio and enforces `MAX_WIRE_CHARS = 8000`.

## Formal Invariants

1. **Total-Correctness Loop Soundness**: Every `while` loop requires an invariant `I` and an integer variant `V` satisfying `(I and C) => V >= 0` and strict decrease across the loop body.
2. **Exact Rational Severity**: Severity equals `killed / (total - equivalent_pruned)` in exact rational arithmetic with zero floating-point rounding.
3. **Interprocedural Weakest-Link Meet**: For every unguarded call edge `u -> v`, `effective_rung(u) <= effective_rung(v)`.
4. **Backend Receipt Parity**: Rust and `--no-rust` Python execution emit byte-identical canonical JSON and `receipt_sha256` digests.

## AIAG-VDA FMEA Controls

| ID | Failure Mode | Effect | S | O | D | Control |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| FMEA-1 | `while` loop omits termination variant | Partial-correctness proof masks infinite loop | 9 | 3 | 2 | Rejects with `MISSING_LOOP_VARIANT` or `NON_DECREASING_LOOP_VARIANT` |
| FMEA-2 | Arithmetic overflows `int64` max boundary | Silent wraparound corrupts safety proof | 9 | 3 | 2 | Arbitrary-precision `BigInt` check emits `ARITHMETIC_OVERFLOW` and `x*` |
| FMEA-3 | Oversized `> 4 MiB` input or deep AST | Memory or stack exhaustion | 8 | 2 | 2 | `MAX_STDIN_BYTES` and `MAX_AST_DEPTH = 64` guards reject pre-traversal |
| FMEA-4 | Mutated loop condition never terminates | Mutation runner hangs CI pipeline | 8 | 4 | 2 | Interpreter `step_cap` halts runaway execution deterministically |
| FMEA-5 | Equivalent mutant survives test suite | False `BLACK` penalty on sound tests | 7 | 4 | 2 | Boundary witness search prunes mutants with zero distinguishing inputs |
| FMEA-6 | Large AST generates excessive mutants | Combinatorial CPU exhaustion | 7 | 3 | 2 | `mutant_budget` fails closed with `MUTANT_BUDGET_EXCEEDED` |
| FMEA-7 | Mutual recursion claims deductive proof | Circular call cycle escalates rung | 8 | 2 | 2 | Tarjan SCC clamps unverified recursion to `R2_EMPIRICAL_TEST` |
| FMEA-8 | Docstring claims `R4_DEDUCTIVE_PROOF` | Unverified function bypasses release gate | 9 | 3 | 2 | AST extractor blocks unsupported claims with `DOCSTRING_SELF_CLAIM_BLOCKED` |
| FMEA-9 | Verified entrypoint calls `R0` helper | Untrusted helper undermines caller guarantee | 9 | 4 | 2 | Weakest-link propagation emits `caller [R_high] -> callee [R_low]` |
