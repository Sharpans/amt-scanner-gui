# AMT Rule-Based File Scanner with Optional Local AI

A **self-contained, read-only desktop file scanner** built with Python's standard library (`tkinter` / `ttk`, `urllib.request`, `threading`, `queue`, `hashlib`), combining deterministic YARA rule scanning with an optional loopback-only local LLM alert explanation pipeline (`Ollama` / `llama.cpp`) and a v2 human-in-the-loop rule drafting & bounded skill assistant.

## Key Architecture & Safety Guarantees
- **Read-Only Core Scanner (`app/files.py`, `app/engine.py`, `app/controller.py`)**: Scans any regular file format (binary, PDF, images, scripts, extensionless) without executing files; skips symlinks/special files; detects oversized files and mid-read changes; computes exact SHA-256 hashes.
- **Advisory-Only Local AI (`app/evidence.py`, `app/local_model.py`, `app/explain.py`)**: Disabled by default (`DISABLED`). Connects strictly to literal loopback (`127.0.0.1` or `::1`), blocks remote hosts, DNS names, URL credentials, HTTP redirects, and proxy env vars. Explicitly disables thinking/reasoning output, bounds evidence & response to 8 KiB, validates 5 structured JSON fields + cited `evidenceId`s, and never alters `FileResult.status`.
- **v2 Human-in-the-Loop Rule Draft & Bounded Skill Assistant (`app/rule_assistant.py`, `app/skill_store.py`)**: Stages AI-drafted YARA candidates to `rules/drafts/`, runs automated 3-gate checks (Compile/Policy -> Target Recall -> Benign False-Positive Backtest), merges only after explicit human approval (with automatic backup & one-click rollback), and enforces a two-layer skill store (immutable core policy + max 20 human-approved lessons).

## Project Structure
- `main.py` — Application entry point
- `AMT Scanner.app` — Native macOS clickable application launcher
- `run_scanner.command` — macOS shell launcher
- `app/` — Core scanner, YARA engine, bounded evidence builder, loopback model adapter, async controller, v2 rule assistant, bounded skill store, result store/exporters, and Tkinter UI
- `rules/default_rules.yar` — Default local YARA rule library
- `test_samples/` — Harmless synthetic samples (`suspicious_alert_sample.txt` & `clean_normal_sample.txt`) for quick verification
- `tests/` — Automated `unittest` suite (35 tests)
- `AMT-Hybrid-YARA-Local-AI.pdf` — Software architecture & security design specification

## How to Run

### Option 1 — macOS Clickable Icon
Double-click `AMT Scanner.app` in Finder (keep it inside the project folder; to place it on Desktop or Dock, drag it to Dock or create a macOS Alias).

### Option 2 — Terminal
```bash
cd amt-scanner-gui
python3 main.py
```
*(On macOS with Homebrew Python, use `/opt/homebrew/bin/python3 main.py`.)*

### Optional Local AI Setup (Ollama)
```bash
ollama pull qwen3.5:9b
```
Ensure Ollama is running on `http://127.0.0.1:11434`, then toggle **Enable AI** in panel 3B after scanning a file.

## How to Run Tests
```bash
python3 -m unittest discover -s tests -v
```
