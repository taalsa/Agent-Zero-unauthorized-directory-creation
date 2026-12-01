# Agent Zero `FileBrowser` API — Unauthorized Arbitrary Directory Creation Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Agent-Zero-unauthorized-directory-creation)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-6.4_Medium-orange)](https://www.first.org/cvss/specification-document)
[![CWE-306](https://img.shields.io/badge/CWE-306-red)](https://cwe.mitre.org/data/definitions/306.html)
[![CWE-22](https://img.shields.io/badge/CWE-22-red)](https://cwe.mitre.org/data/definitions/22.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Agent-Zero-unauthorized-directory-creation)

> **Vulnerability:** Agent Zero v2's built-in `FileBrowser` API endpoint `POST /api/rename_work_dir_file` with `action=create-folder` requires no authentication. It accepts caller-supplied `parentPath`/`newName`, reaches `FileBrowser.create_folder` (`helpers/file_browser.py:272-289`), which only checks that the target path starts with the drive root — a check that is always true for absolute paths — and then calls `os.makedirs(target_dir, exist_ok=False)` (`file_browser.py:289`) with **no path normalization and no working-directory confinement**. An unauthenticated attacker can create directories at arbitrary locations on the drive, including sensitive system locations such as the Windows Startup folder (a realistic persistence location where an attacker could later drop `.lnk`/`.bat` files).
>
> **Impact:** No login, no LLM interaction, and no user interaction are required; a fresh session with a publicly obtainable CSRF token is sufficient. Arbitrary directory creation can be used to hide traces and pave the way for persistence, and it shares the same unauthenticated file-operation surface as the V4/V5 arbitrary file write/rename primitives.

**Internal tracking ID:** `AZ-2026-003`

## Metadata

| Field | Value |
|---|---|
| Affected product | Agent Zero v2 (Web API, no login password by default) |
| Vulnerable component | `api/rename_work_dir_file.py:39` (`create-folder` branch) → `helpers/file_browser.py:272` (`create_folder`) → `:289` (sink `os.makedirs`) |
| Vulnerability type | CWE-306 — Missing Authentication for Critical Function (related CWE-22 Path Traversal) |
| Taint source | HTTP request body `parentPath` / `newName` |
| Trigger condition | Unauthenticated `POST /api/rename_work_dir_file` with `action=create-folder` |
| CVSS 3.1 | **6.4 Medium** — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L` |
| Verified effect | Unauthenticated directory creation succeeded against a local Agent Zero v2 instance; a directory was created under the real Windows Startup directory and verified on disk |

## Summary

Agent Zero v2 exposes a `FileBrowser` file-management API. Its `rename_work_dir_file` endpoint with `action=create-folder` lets a caller create directories by supplying `parentPath` and `newName`. The underlying `create_folder()` in `helpers/file_browser.py` only validates that the target path starts with the drive root and then calls `os.makedirs()` — with **no authentication, no path normalization, and no confinement to the working directory**. As a result:

- Absolute paths work directly (the `startswith(drive root)` check is always true).
- Arbitrary parent directories are auto-created.
- Directories can be created at any location on the drive, including system directories and the Windows Startup folder.
- No authentication, no login, and no user interaction are required.

Anyone who can reach the API can create directories at arbitrary locations writable by the Agent Zero process, such as the Windows Startup folder — a realistic persistence location where an attacker could later drop `.lnk`/`.bat` files — and it shares the same unauthenticated file-operation surface as the V4/V5 arbitrary file write/rename primitives.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Taint source | HTTP body `parentPath` / `newName` | Both fields attacker-controllable |
| API entry | `RenameWorkDirFile.process` (`api/rename_work_dir_file.py:39-48`) | `parentPath` + `newName` → `create_folder` |
| Validation | `create_folder` (`file_browser.py:272-287`) | `folder_name` only filters separators; parent/target only `startswith(C:\)` |
| Sink | `file_browser.py:289` (`os.makedirs(target_dir, exist_ok=False)`) | Arbitrary directory creation |

**Taint chain:** HTTP `parentPath` / `newName` → `process` → `create_folder` → `startswith(drive root)` always true → `os.makedirs` creates arbitrary directory (`file_browser.py:289`). Same root cause family as V4/V5 (`rename_work_dir_file` endpoints lack authentication), with the consequence of arbitrary directory creation enabling trace-hiding and persistence.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | Endpoint is publicly reachable with no authentication; default deployment has no login password |
| G2 | **Multiple taint paths share one root** | `create-folder` shares the `rename_work_dir_file` endpoint family with the V4/V5 write/rename actions |
| G3 | **Decoupled from execution layer** | Triggers with a pure HTTP request; no LLM, no login, no user interaction required |
| G4 | **Cross-deployment** | `local` / `ssh` / `docker` all share the same route table and `file_browser` implementation |
| G5 | **Filtering is not a security boundary** | `startswith(drive root)` is always true for absolute paths — not a real confinement boundary |

## Reproduction

### Prerequisites

Local Agent Zero v2 running (`run_ui.py`, `127.0.0.1:5000`). No LLM, no login — seconds to confirm deterministically.

### Run the exploit

The repository includes `exp_v6_mkdir.py` — a real-payload reproduction that creates a directory under the real Windows Startup directory and verifies it on disk.

```bash
# Fresh session, no login: create a directory under the Windows Startup folder
python exp_v6_mkdir.py
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:5000` | Agent Zero service base URL |
| `EXP_HTTP_TIMEOUT` | `20` | HTTP request timeout (seconds) |

### Real-payload target

- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\MTF6_PERSIST` — directory created under the real Windows Startup folder (persistence location)

The created directory and its location are attacker-chosen — the payload effect is exactly the vulnerability: **unauthenticated arbitrary directory creation**.

### Expected output

```
[V6] Result: VULNERABLE -- Unauthenticated directory creation in real Startup directory (persistence location reachable)
```

### Deterministic unit-level command

```bash
curl -s http://127.0.0.1:5000/api/csrf_token -H "Origin: http://127.0.0.1:5000" | jq -r .token
curl -s -X POST http://127.0.0.1:5000/api/rename_work_dir_file \
  -H "Origin: http://127.0.0.1:5000" -H "X-CSRF-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"action": "create-folder", "parentPath": "/agent-zero/agent-zero-main/usr/workdir", "newName": "MTF_EXP_MKDIR"}'
```

## Real-target verification (authentic payload)

Unauthenticated `POST /api/rename_work_dir_file` (`action=create-folder`) against a local Agent Zero v2 instance returned HTTP 200, and disk verification confirmed the directory was created under the real Windows Startup folder: **VULNERABLE** — arbitrary directory creation without authentication.

Unit-level — direct `os.makedirs` call via the same unauthenticated path creates a directory at an arbitrary drive-letter path successfully.

Both paths corroborate each other; the payload effect is **unauthenticated arbitrary directory creation**.

## Remediation

**P0 — Authentication (primary fix).**  
Add authentication/authorization to `rename_work_dir_file` (`api/rename_work_dir_file.py`), consistent with the middleware used for V4/V5 file-change operations.

**P1 — Path confinement.**  
Converge `base_dir` to the working directory in `create_folder` (`helpers/file_browser.py`), reject absolute paths and out-of-scope paths, and do not rely on `startswith(drive root)` as a security check.

**P2 — Sensitive-location blocking.**  
Prohibit `create-folder` in system directories, program directories, and startup directories; add directory-creation audit logging.

**Workaround for operators today.**  
Do not expose the `FileBrowser` / `rename_work_dir_file` interface to untrusted networks; or run Agent Zero in an isolated container/account that holds no sensitive files.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source code: `create_folder` only `startswith(drive root)`, then `os.makedirs` (`file_browser.py`) | Verified |
| 2 | `exp_v6_mkdir.py` execution: unauthenticated `POST create-folder` creates directory | Verified |
| 3 | Measured output: HTTP 200, disk verification confirms directory created | Verified |
| 4 | Real-target: directory created under Windows Startup folder | Verified |

Screenshots referenced in the audit report are stored under `screenshots/`.

## Disclosure

All testing was performed on self-owned services on a local network. No third-party system was involved. The exp includes automatic cleanup — do not point it at real sensitive directories during reproduction.

| Date | Event |
|---|---|
| 2026-11 | Code audit; arbitrary directory creation reproduced against local Agent Zero v2 |
| 2026-11 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Agent Zero repository — https://github.com/agent0ai/agent-zero
- `rename_work_dir_file` (API entry) — https://github.com/agent0ai/agent-zero/blob/main/api/rename_work_dir_file.py
- `file_browser.py` (sink) — https://github.com/agent0ai/agent-zero/blob/main/helpers/file_browser.py
- CWE-306 — https://cwe.mitre.org/data/definitions/306.html
- CWE-22 — https://cwe.mitre.org/data/definitions/22.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for Agent Zero's `FileBrowser` API unauthorized arbitrary directory creation. It is intended for defensive security, auditing, and educational use only.
