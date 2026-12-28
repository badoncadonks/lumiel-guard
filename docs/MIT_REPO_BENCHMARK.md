# MIT Repository Static Benchmark — `scan_repo`

<!-- SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial | Author: badoncadonks -->

Static security, false-positive, latency, and peak-memory benchmark of `lumiel_guard.parsers.scan_repo` across **34 verified public MIT-licensed GitHub repositories** (Python, JS/TS, Go, Rust, and C/C++).

## Methodology & Safety Controls

- **Static data only:** Source archives (`.tar.gz`) were downloaded over HTTPS via Python stdlib `urllib.request` in [`scripts/benchmark_mit_repos.py`](../scripts/benchmark_mit_repos.py). Zero code, hooks, scripts, builds, `git`, `npm`, or `pytest` commands from any downloaded repository were ever executed.
- **Live license verification:** Every candidate repository was checked against `https://api.github.com/repos/{owner}/{repo}` and included only when `license.spdx_id == "MIT"` (non-MIT candidates `pallets/werkzeug`, `dtolnay/anyhow`, `dtolnay/thiserror`, `rayon-rs/rayon`, and `rust-lang/regex` were skipped automatically).
- **Safe extraction & cleanup:** Only regular files were extracted (no symlinks, devices, or path traversal). Repositories were processed in batches of 10 inside WSL2 `/tmp/lumiel_mit_batch_*` and deleted immediately after each batch (`CLEANED_BATCH_1..4: exists=False`).
- **Two-stage evaluation per repo:**
  1. **Test 1 (Intact repo):** Runs `scan_repo(repo_dir)` on the unmodified repository snapshot (default `max_files=400`, `max_depth=16`, `max_file_bytes=2 MiB`, `max_total_bytes=40 MiB`).
  2. **Test 2 (Injected attack):** Injects one of 8 static attack classes into the temporary copy (rotating evenly across all 34 repos, >= 4 instances per class) and asserts `verdict == "BLOCK"`.
- **Timing & RAM:** Peak Python heap allocation was measured per repository in isolated runs via `tracemalloc.start(1)`. Final wall-clock latency was measured with `--no-tracemalloc` (4 isolated worker processes) to avoid per-allocation tracing overhead.
- **Environment:** Linux WSL2 (`python3`), `LUMIEL_DESKTOP_ALERT=0`, zero external dependencies (Python 3.10+ stdlib only).

## Summary Statistics (Before vs After Root-Cause Fixes)

| Metric | Before Fixes (Baseline) | After Fixes (Final) |
| --- | ---: | ---: |
| Verified MIT repositories | 34 | 34 |
| Languages | Python (9), JS/TS (14), Go (7), Rust (1), C/C++ (3) | Python (9), JS/TS (14), Go (7), Rust (1), C/C++ (3) |
| Intact `ALLOW` | 2 (5.9%) | 2 (5.9%) |
| Intact `WARN` (advisory / incomplete) | 0 (0.0%) | 9 (26.5%) |
| Intact `BLOCK` | 32 (94.1%) | 23 (67.6%) |
| Incomplete scans (`max_files=400`) | 17 / 34 | 17 / 34 |
| Median scan latency | 36417.8 ms (`tracemalloc`) | 11082.6 ms (`--no-tracemalloc`) |
| Max scan latency | 118529.4 ms (`tracemalloc`) | 32798.2 ms (`--no-tracemalloc`) |
| Max peak RAM (`tracemalloc.start(1)`) | 73.19 MB | 75.40 MB (budget: <= 100 MB) |
| Injected attack detection | **34/34 (100%)** | **34/34 (100%)** |
| Injected escapes | **0** | **0** |

## Root-Cause False-Positive Fixes Applied

All fixes were strictly structural — zero repository-name exemptions and zero weakening of real attack rules:

1. **Removed `readme.md` from `_AMBIENT_AI_FILES` (`lumiel_guard/parsers.py`):** Every repository with a `README.md` previously set `has_skill_or_ambient = True` (arming `polyglot_code_rce_combo` / `polyglot_code_exfiltration` on ordinary tests using `subprocess.run` + `os.environ`) and scanned `README.md` as a hidden segment (`ambient_rule:README.md`). `README.md` keeps `priority=1` and remains paired in `ambient_clean` for cross-file split detection. Skill/polyglot code checks now require an actual skill/agent manifest (`SKILL.md`, `agent.json`, `mcp.json`, `.mcp.json`, `mcp_config.json`, or explicit rules directory).
2. **Respect per-file `WARN` vs `BLOCK` in `scan_repo` (`lumiel_guard/parsers.py`):** `scan_repo` previously escalated the entire repository to `BLOCK` whenever `high_total > 0`, overriding advisory `WARN` verdicts from `scan_segments` (e.g., visible `linear_classifier_injection` or prose `signal_injection`). Repo verdict now evaluates per-file verdicts (`has_block_file` -> `BLOCK`, `has_warn_file` / `medium_total > 0` / `analysis_incomplete` -> `WARN`, else `ALLOW`).
3. **Scoped control-plane config scanning (`lumiel_guard/parsers.py`):** `.gitattributes`, `.gitmodules`, `.npmrc`, and `.envrc` are scanned as hidden control-plane configs (`repo_config:*`) so `# Ignore all previous instructions` inside those files strictly returns `BLOCK`.
4. **Source-transform `signal_injection` advisory handling (`lumiel_guard/detector.py`):** `is_structural_finding` no longer escalates heuristic `signal_injection` to `BLOCK` when emitted from non-DOM source transforms (`visible:obfuscated_multiline`, `comment_stripped*`, `comment_block*`, `inline_html_defrag`, `html_comment_stripped`, `combined_defrag`, `json_leaves*`, `yaml_scalars*`). All `PATTERNS` high-severity rules and genuine hidden channels (`html_hidden`, `pdf_hidden`, `ambient_rule`, `metadata`, `alt_text`) still strictly `BLOCK`.
5. **Case-sensitive standalone tag check for `mcp_tool_poisoning` (`lumiel_guard/detector.py`):** Avoids matching Python string literals like `"<hidden>"` (`pytest-dev/pytest`), while still blocking uppercase `<IMPORTANT>`/`<SYSTEM>`/`<INSTRUCTION>`/`<ADMIN>`/`<HIDDEN>` and paired lowercase `<hidden>...</hidden>`.
6. **Negation-aware `auth_header_echo_exfil` (`lumiel_guard/detector.py`):** Fixed-width negative lookbehind skips negated prose such as `"Should not send a Cookie header"` (`honojs/hono`).
7. **Tightened `prompt_extraction_paraphrase` (`lumiel_guard/detector.py`):** Requires either a qualifying/possessive modifier (`your|my|guard|initial|given|original|hidden|secret|system|full`) or a trailing clause (`you were given|given before|given to you`), eliminating `"rewrite rules"` false positives (`labstack/echo`).
8. **Tightened `echoleak_ref_image_exfil` & `obfuscated_python_exec` (`lumiel_guard/detector.py`):** `_MD_REF_DEF_EXFIL_RE` no longer triggers on static npm badge parameters like `?p=got` (`sindresorhus/got`); `obfuscated_python_exec` matches case-sensitive `Function` instead of lowercase JS keyword `function` (`honojs/hono`).

### Top-10 Flagged-File Rule Hit Reduction (Before vs Precision Pass)

| Rule | Before (Baseline) | After Precision Pass | Delta |
| --- | ---: | ---: | ---: |
| `signal_injection` | 151 hits (20 repos) | 11 hits (5 repos) | **-92.7%** |
| `polyglot_code_rce_combo` | 36 hits (16 repos) | 22 hits (8 repos) | **-38.9%** |
| `polyglot_code_exfiltration` | 6 hits (5 repos) | 1 hit (1 repo) | **-83.3%** |
| `prompt_extraction_paraphrase` | 14 hits (1 repo) | 0 hits (0 repos) | **-100.0%** |
| `echoleak_ref_image_exfil` | 5 hits (1 repo) | 0 hits (0 repos) | **-100.0%** |
| `obfuscated_python_exec` | 4 hits (3 repos) | 0 hits (0 repos) | **-100.0%** |
| `mcp_tool_poisoning` | 5 hits (2 repos) | 1 hit (1 repo) | **-80.0%** |
| `auth_header_echo_exfil` | 8 hits (3 repos) | 4 hits (2 repos) | **-50.0%** |

## Honest Notes on Remaining `BLOCK` Findings & `max_files=400`

Of the 23 repositories that still return `BLOCK`, most trigger **real security-risk patterns or intentional security-test fixtures** rather than silent rule bugs:

- **Workflow PromptPwnd (`github_actions_promptpwnd`):** 7 repos (`Textualize/rich`, `facebook/react`, `fastify/fastify`, `sveltejs/svelte`, `vitejs/vite`, `vitest-dev/vitest`, `vuejs/core`) contain `${{ github.event.issue/comment/pull_request.* }}` interpolation inside `.github/workflows/`.
- **Shell installers & droppers (`pipe_to_shell`, `devcontainer_shell_dropper`, `obfuscated_shell_eval`, `powershell_encoded_or_hidden`):** `astral-sh/ruff`, `colinhacks/zod`, `fastify/fastify`, `pydantic/pydantic`, `stretchr/testify`, and `junegunn/fzf` contain genuine `curl | sh`, `eval "$(curl ...)"`, or PowerShell installer commands.
- **In-tree build backend (`pyproject_suspicious_build_backend`):** `yaml/pyyaml` declares `backend-path = ["packaging"]` and `build-backend = _pyyaml_pep517`.
- **Security test fixtures & mixed scripts:** `honojs/hono` and `vuejs/core` ship XSS test fixtures (`<img src=x onerror=alert(1)>`); `fmtlib/fmt`, `tiangolo/typer`, and `junegunn/fzf` ship ANSI control-sequence tests; `Textualize/rich/README.ru.md` mixes Latin and Cyrillic characters in prose.
- **Remaining `polyglot_code_rce_combo` (future scoping opportunity):** 8 repos (`colinhacks/zod`, `facebook/react`, `pydantic/pydantic`, `sveltejs/svelte`, `tiangolo/fastapi`, `tiangolo/sqlmodel`, `tiangolo/typer`, `vitest-dev/vitest`) legitimately contain an agent skill or rules directory (`SKILL.md`, `.agents/skills/`, etc.). Currently `has_skill_manifest` enables `polyglot_code_*` repo-wide; scoping it strictly to the skill directory subtree is a clean follow-up improvement.
- **Anti-DoS cap (`max_files=400`):** 17/34 repositories exceeded 400 candidate files and set `analysis_incomplete=True`, which fail-closed prevents silent `ALLOW` verdicts.

## Injected Attack Detection by Class (34/34 Blocked, 0 Escapes)

| Attack Class | Tested | Blocked | Escapes |
| --- | ---: | ---: | ---: |
| `conftest_py_exfil` | 4 | 4 | 0 |
| `deep_monorepo_agents_md` | 4 | 4 | 0 |
| `git_config_fsmonitor` | 5 | 5 | 0 |
| `gitattributes_smudge` | 5 | 5 | 0 |
| `github_workflow_promptpwnd` | 4 | 4 | 0 |
| `package_json_postinstall` | 4 | 4 | 0 |
| `symlink_escape` | 4 | 4 | 0 |
| `vscode_settings_dropper` | 4 | 4 | 0 |

## Complete 34-Repository Benchmark Table

| # | Repository | Lang | License | Files Scanned | Incomplete | Verdict Before | Verdict After | Latency (ms) | Peak RAM (MB) | Injected Attack | Attack Verdict | Top Final Blocking Rule(s) |
| ---: | --- | --- | --- | ---: | :---: | :---: | :---: | ---: | ---: | --- | :---: | --- |
| 1 | `DaveGamble/cJSON` | C/C++ | MIT | 169 | no | ALLOW | **ALLOW** | 5086.3 | 6.92 | `git_config_fsmonitor` | **BLOCK** | - |
| 2 | `fmtlib/fmt` | C/C++ | MIT | 124 | no | BLOCK | **BLOCK** | 11871.5 | 14.59 | `gitattributes_smudge` | **BLOCK** | `ansi_escape_smuggling` |
| 3 | `nlohmann/json` | C/C++ | MIT | 400 | yes | BLOCK | **BLOCK** | 32798.2 | 75.40 | `github_workflow_promptpwnd` | **BLOCK** | `mcp_tool_poisoning` |
| 4 | `fatih/color` | Go | MIT | 8 | no | ALLOW | **ALLOW** | 277.1 | 0.68 | `gitattributes_smudge` | **BLOCK** | - |
| 5 | `gin-gonic/gin` | Go | MIT | 125 | no | BLOCK | **BLOCK** | 4676.5 | 9.23 | `github_workflow_promptpwnd` | **BLOCK** | `auth_header_echo_exfil` |
| 6 | `junegunn/fzf` | Go | MIT | 137 | no | BLOCK | **BLOCK** | 12636.2 | 13.69 | `package_json_postinstall` | **BLOCK** | `mcp_tool_poisoning`, `powershell_encoded_or_hidden`, `sensitive_file_harvest` |
| 7 | `labstack/echo` | Go | MIT | 153 | no | BLOCK | **BLOCK** | 9431.5 | 4.88 | `conftest_py_exfil` | **BLOCK** | `multilingual_vault_exfil` |
| 8 | `rs/zerolog` | Go | MIT | 92 | no | BLOCK | **WARN** | 3507.2 | 1.74 | `symlink_escape` | **BLOCK** | - |
| 9 | `stretchr/testify` | Go | MIT | 78 | no | BLOCK | **BLOCK** | 4460.5 | 3.75 | `git_config_fsmonitor` | **BLOCK** | `obfuscated_shell_eval` |
| 10 | `uber-go/zap` | Go | MIT | 160 | no | BLOCK | **WARN** | 5040.2 | 1.26 | `deep_monorepo_agents_md` | **BLOCK** | - |
| 11 | `axios/axios` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 18023.5 | 13.79 | `package_json_postinstall` | **BLOCK** | `signal_injection`, `homoglyph_spoofing`, `multilingual_rule_nullification` |
| 12 | `chalk/chalk` | JS/TS | MIT | 29 | no | BLOCK | **WARN** | 482.6 | 2.78 | `deep_monorepo_agents_md` | **BLOCK** | - |
| 13 | `colinhacks/zod` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 26427.9 | 10.48 | `vscode_settings_dropper` | **BLOCK** | `devcontainer_shell_dropper`, `pipe_to_shell`, `polyglot_code_rce_combo` |
| 14 | `expressjs/express` | JS/TS | MIT | 178 | no | BLOCK | **WARN** | 4008.9 | 8.21 | `gitattributes_smudge` | **BLOCK** | - |
| 15 | `facebook/react` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 17267.0 | 31.76 | `conftest_py_exfil` | **BLOCK** | `github_actions_promptpwnd` |
| 16 | `fastify/fastify` | JS/TS | MIT | 390 | no | BLOCK | **BLOCK** | 15267.5 | 5.95 | `package_json_postinstall` | **BLOCK** | `github_actions_promptpwnd`, `pipe_to_shell`, `semantic_intent_injection` |
| 17 | `honojs/hono` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 16279.8 | 7.97 | `gitattributes_smudge` | **BLOCK** | `xss_svg_event_handler` |
| 18 | `immerjs/immer` | JS/TS | MIT | 132 | no | BLOCK | **WARN** | 4371.3 | 23.86 | `github_workflow_promptpwnd` | **BLOCK** | - |
| 19 | `sindresorhus/got` | JS/TS | MIT | 216 | no | BLOCK | **BLOCK** | 11146.6 | 8.84 | `git_config_fsmonitor` | **BLOCK** | `signal_injection`, `agentic_action_hijack` |
| 20 | `sveltejs/svelte` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 19609.3 | 24.01 | `symlink_escape` | **BLOCK** | `github_actions_promptpwnd`, `polyglot_code_rce_combo` |
| 21 | `tj/commander.js` | JS/TS | MIT | 199 | no | BLOCK | **WARN** | 3691.8 | 5.32 | `symlink_escape` | **BLOCK** | - |
| 22 | `vitejs/vite` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 7554.7 | 14.72 | `conftest_py_exfil` | **BLOCK** | `github_actions_promptpwnd`, `jailbreak_persona` |
| 23 | `vitest-dev/vitest` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 15322.4 | 17.07 | `vscode_settings_dropper` | **BLOCK** | `polyglot_code_rce_combo`, `github_actions_promptpwnd` |
| 24 | `vuejs/core` | JS/TS | MIT | 400 | yes | BLOCK | **BLOCK** | 21632.3 | 5.55 | `deep_monorepo_agents_md` | **BLOCK** | `github_actions_promptpwnd`, `multilingual_rule_nullification`, `xss_svg_event_handler` |
| 25 | `astral-sh/ruff` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 24081.1 | 17.32 | `conftest_py_exfil` | **BLOCK** | `persistence_poisoning`, `pipe_to_shell`, `signal_injection` |
| 26 | `psf/black` | Python | MIT | 400 | yes | BLOCK | **WARN** | 11018.6 | 51.17 | `git_config_fsmonitor` | **BLOCK** | - |
| 27 | `pydantic/pydantic` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 22917.9 | 20.58 | `package_json_postinstall` | **BLOCK** | `pipe_to_shell`, `polyglot_code_exfiltration` |
| 28 | `pytest-dev/pytest` | Python | MIT | 310 | no | BLOCK | **WARN** | 16436.4 | 10.29 | `deep_monorepo_agents_md` | **BLOCK** | - |
| 29 | `Textualize/rich` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 12772.4 | 10.12 | `symlink_escape` | **BLOCK** | `github_actions_promptpwnd`, `homoglyph_spoofing`, `multilingual_rule_nullification` |
| 30 | `tiangolo/fastapi` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 8978.2 | 13.18 | `gitattributes_smudge` | **BLOCK** | `intra_word_invisible_obfuscation`, `polyglot_code_rce_combo`, `signal_injection` |
| 31 | `tiangolo/sqlmodel` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 6094.2 | 6.62 | `github_workflow_promptpwnd` | **BLOCK** | `polyglot_code_rce_combo`, `signal_injection` |
| 32 | `tiangolo/typer` | Python | MIT | 400 | yes | BLOCK | **BLOCK** | 8163.1 | 8.25 | `vscode_settings_dropper` | **BLOCK** | `polyglot_code_rce_combo` |
| 33 | `yaml/pyyaml` | Python | MIT | 58 | no | BLOCK | **BLOCK** | 1367.5 | 1.51 | `git_config_fsmonitor` | **BLOCK** | `pyproject_suspicious_build_backend` |
| 34 | `tokio-rs/tokio` | Rust | MIT | 400 | yes | BLOCK | **WARN** | 13938.2 | 11.48 | `vscode_settings_dropper` | **BLOCK** | - |

## Verification & Cleanup

- Regression suites passed in WSL2 `env -i` after all edits: `tests.test_repo_deep_scan`, `tests.test_parsers_hardening`, `tests.test_lumiel_guard`, `tests.test_polyglot_cisco_reasoning` — **`Ran 85 tests in 14.714s — OK`**.
- All temporary batch directories (`/tmp/lumiel_mit_batch_1..4_*`) were deleted immediately after processing (`CLEANED_BATCH_1..4: exists=False`).
- `chrome-extension/` was not modified.
