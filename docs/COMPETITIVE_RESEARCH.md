# code-probatio Competitive Research

## 1. Executive Scope

`code-probatio` addresses verification epistemology for AI-assisted and high-assurance software pipelines. Teams often conflate assertion checks, coverage metrics, mutation testing, and deductive proofs. `code-probatio` separates these evidence classes into five explicit rungs and verifies transitions mechanically.

## 2. Foundational Literature

1. **Hoare Logic (Hoare, 1969)**: C. A. R. Hoare introduced `{P} S {Q}` triples in *CACM* 12(10) for pre- and postcondition proofs.
2. **Weakest Preconditions (Dijkstra, 1975)**: Edsger W. Dijkstra defined `wp(S, Q)` predicate transformers in *CACM* 18(8) for total-correctness derivation.
3. **Curry-Howard Isomorphism (Howard, 1980)**: William A. Howard linked constructive proof terms to typed programs for independent certificate verification.
4. **Severe Testing Epistemology (Mayo, 2018)**: Deborah G. Mayo showed that tests corroborate claims only when they reliably catch specific target faults.
5. **Strongly Connected Components (Tarjan, 1972)**: Robert E. Tarjan gave linear-time `O(V + E)` cycle condensation, powering our interprocedural rung solver.

## 3. Tool Landscape Comparison

| Tool | Primary Method | Runtime Dependencies | Overflow Semantics | Equivalent Mutant Handling | Call-Graph Epistemic Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `code-probatio` | Dijkstra `wp` + Mayo `Fraction` + Tarjan 5-rung gate | Zero (`stdlib` + Pure Safe Rust) | Explicit `int64`, `uint64`, and `bigint` | Automatic boundary witness pruning | Built-in (`R0`..`R4`) |
| `CrossHair` | Symbolic execution over Python via SMT | `z3-solver` C++ binary | Unbounded Python `int` by default | Not a mutation engine | None |
| `mutmut` | AST mutation runner for Python pytest suites | Third-party Python packages | Host Python runtime | Manual developer review | None |
| `Cosmic Ray` | Distributed Python mutation testing | Celery / worker dependencies | Host Python runtime | Manual developer review | None |
| `Dafny` | Verification-aware language lowering to Boogie/Z3 | `.NET` runtime + Z3 | `int` and `bv64` types | Not a mutation engine | Verification-only |
| `Why3` | Deductive verification platform with multi-SMT backends | OCaml + external provers | Theory-specific integers | Not a mutation engine | Verification-only |

## 4. Competitor Profiles

### CrossHair (`pschanely/CrossHair`)

- **Mechanism**: Concolic and symbolic execution of Python functions backed by Z3.
- **Strengths**: Finds counterexamples for rich Python standard-library types and PEP 316 / icontract postconditions.
- **Trade-off vs `code-probatio`**: Requires bundling the native Z3 solver, does not compute Deborah Mayo mutation severity ratios, and does not propagate epistemic rungs across call graphs.

### mutmut and Cosmic Ray

- **Mechanism**: Rewrite Python ASTs on disk or in memory and invoke external test runners per mutant.
- **Strengths**: Broad syntax coverage across large application repositories.
- **Trade-off vs `code-probatio`**: Cannot prove whether a surviving mutant is semantically equivalent, does not synthesize distinguishing witness vectors `x_witness`, and lacks deductive `wp` verification.

### Dafny and Why3

- **Mechanism**: Full deductive verification languages using external SMT solvers (Z3, CVC5, Alt-Ergo).
- **Strengths**: Expressive quantified invariants, algebraic datatypes, and deep mathematical libraries.
- **Trade-off vs `code-probatio`**: Heavyweight toolchain installation and non-deterministic solver timeouts make them unsuitable as lightweight zero-dependency MCP pre-merge gates.

## 5. Selection Guidance

- **Select `code-probatio`** when you need an offline, zero-dependency, deterministic CLI or MCP gate that combines bounded Hoare `wp` proofs, exact rational mutation severity, witness synthesis, and interprocedural epistemic rung enforcement.
- **Select `CrossHair`** when exploring symbolic paths across arbitrary Python classes with Z3 available.
- **Select `Dafny` or `Why3`** when authoring full machine-checked proofs over unbounded recursive data structures.
- **Select `mutmut`** when running broad regression mutation sweeps across existing pytest repositories.

## 6. Threat and Failure Coverage

| Risk | Handled by `code-probatio` | Mechanism |
| :--- | :--- | :--- |
| False confidence from trivial unit tests | Yes | `prove_severity()` enforces exact `Fraction` threshold over non-equivalent mutants |
| Signed 64-bit integer wraparound at `2^63 - 1` | Yes | `prove_wp(..., domain="int64")` emits `ARITHMETIC_OVERFLOW` and `x*` |
| Proof spoofing via docstrings or comments | Yes | `audit_ladder()` blocks unsupported claims with `DOCSTRING_SELF_CLAIM_BLOCKED` |
| High-assurance caller invoking unverified helper | Yes | Tarjan SCC propagation emits weakest-link call chain |
| Trojan-Source BiDi characters in specs | Yes | Pre-parse firewall rejects `U+202A..U+202E`, `U+2066..U+2069`, and NUL bytes |
