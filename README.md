# code-probatio

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## About

Zero-dependency Python and Pure Safe Rust software-verification epistemology prover: weakest-precondition & Curry-Howard AST proof-certificate verifier, Deborah Mayo post-data severe mutation-power prover, and 5-rung epistemic escalation gate.

- **Package**: `code-probatio` (`code_probatio`), version `0.1.0`, Apache-2.0 license.
- **Runtime**: Python 3.10+ (`dependencies = []`) and Pure Safe Rust (`#![forbid(unsafe_code)]`, zero external crates).
- **Topics**: `ast`, `deterministic`, `formal-verification`, `hoare-logic`, `mcp`, `model-context-protocol`, `mutation-testing`, `python`, `rust`, `static-analysis`, `weakest-precondition`, `zero-dependency`.

## Core Verification Problem

Passing unit tests rarely prove software correctness. Weak assertions miss signed 64-bit overflows, off-by-one boundaries, and unverified helper calls.

`code-probatio` evaluates code claims across three formal engines:

1. **GREEN (`wp_probatio`)**: Proves `Pre => wp(Program, Post)` over `int64`, `uint64`, and `bigint` ASTs. On `BLACK`, it emits a concrete counterexample `x*` or flags missing loop variants.
2. **BLUE-1 (`mayo_mut`)**: Computes Deborah Mayo exact rational mutation severity `SEV(T, Delta_C)` via `fractions.Fraction`. It prunes equivalent mutants and emits distinguishing boundary inputs `x_witness`.
3. **BLUE-2 (`epistemic_ladder`)**: Enforces a 5-rung epistemic hierarchy using Tarjan strongly connected components (SCC). It blocks docstring self-claims and reports unguarded weakest-link call chains.

```text
  [WP + Curry-Howard (GREEN)] ----+
                                  +--> [certify_pipeline] --> WHITE / BLACK + SHA-256 Receipt
  [Mayo Mutation Power (BLUE-1)] -+             ^
                                                |
  [5-Rung Tarjan Gate (BLUE-2)] ----------------+
```

## Five-Rung Epistemic Ladder

| Rung | Identifier | Required Machine Evidence |
| :--- | :--- | :--- |
| `0` | `R0_HEARSAY` | Unverified code, comments, or unsupported docstring claims |
| `1` | `R1_ASSERTION` | Runtime `assert` statements or contract guards |
| `2` | `R2_EMPIRICAL_TEST` | Passing empirical test suite (`test_count >= 1`) |
| `3` | `R3_SEVERE_CORROBORATION` | Passing tests plus Mayo mutation severity `SEV >= threshold` |
| `4` | `R4_DEDUCTIVE_PROOF` | Machine-checked WP proof certificate plus 64-hex SHA-256 receipt |

## Installation

Install the Python package and build the Pure Safe Rust worker binary:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/code-probatio-worker src/code_probatio/_bin/code-probatio-worker
chmod +x src/code_probatio/_bin/code-probatio-worker
```

Install optional test and lint tools:

```bash
pip install -e ".[dev]"
```

## Quickstart

### Python API and Contract Decorators

```python
from code_probatio import certify_pipeline, invariant_contract, prove_wp, rule_contract


@rule_contract(rung="R4_DEDUCTIVE_PROOF", min_severity="1/1", modality="MUST")
@invariant_contract("x >= 0", domain="int64")
def increment_clamped(x: int) -> int:
    return x + 1


result = prove_wp(
    {
        "domain": "int64",
        "variables": {"x": {"min": 0, "max": 100}},
        "pre": "x >= 0 and x <= 100",
        "program": {"op": "assign", "target": "y", "expr": "x + 1"},
        "post": "y > x",
    }
)
assert result["verdict"] == "WHITE"
```

### Command-Line Interface (`code-probatio`)

Every CLI subcommand supports `--json` and `--no-rust`:

```bash
code-probatio prove-wp spec.json --json
code-probatio check-certificate cert.json --json
code-probatio prove-severity mayo.json --json
code-probatio audit-ladder ladder.json --json
code-probatio certify-pipeline bundle.json --json
code-probatio render-report result.json --format svg
code-probatio doctor --json
```

### Stdio MCP Server (`code-probatio-mcp`)

Run the built-in self-test across all seven Model Context Protocol tools:

```bash
code-probatio-mcp --self-test
```

| MCP Tool | Function |
| :--- | :--- |
| `code_probatio_prove_wp` | Verify `Pre => wp(S, Post)` and synthesize counterexample `x*` |
| `code_probatio_check_certificate` | Check a Curry-Howard proof term and recompute WP obligations |
| `code_probatio_prove_severity` | Compute exact `Fraction` mutation severity `SEV(T, Delta_C)` |
| `code_probatio_synth_boundary_witness` | Generate distinguishing inputs `x_witness` for unkilled mutants |
| `code_probatio_audit_ladder` | Audit 5-rung Tarjan SCC weakest-link call graphs |
| `code_probatio_certify_pipeline` | Execute unified WP, Mayo severity, and ladder certification |
| `code_probatio_doctor` | Report Python runtime and Rust worker health |

## Competitive Summary

| Capability | `code-probatio` | `CrossHair` | `mutmut` | `Dafny` |
| :--- | :--- | :--- | :--- | :--- |
| Zero runtime dependencies | Yes (`stdlib` + safe Rust) | No (`z3-solver`) | No | No (`.NET` + Z3) |
| Signed `int64` overflow witness `x*` | Yes | Python `int` only | No | Fixed bitvectors |
| Equivalent-mutant witness pruning | Yes | N/A | Manual | N/A |
| 5-rung Tarjan SCC epistemic gate | Yes | No | No | No |
| Built-in Stdio MCP server | Yes (7 tools) | No | No | No |

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for formal invariants and FMEA controls.
Read [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) for external tool benchmarks.
