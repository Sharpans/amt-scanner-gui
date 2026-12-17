"""Refined, beginner-friendly Tkinter GUI framework for the Rule-Based File Scanner.

Features:
- Modern, calm light aesthetic using soft hairline cards (`make_card`) with
  zero harsh black default borders.
- Clear 3-step visual workflow:
    STEP 1: Choose Target & Start Scan (with auto-bound `rules/default_rules.yar`)
    Overview: Live status pill + 4 color-accented KPI stat tiles
    STEP 2: Scan Results table (left)
    STEP 3: Unified Selected-File Inspector (right) with 3A Rule Evidence &
            3B Optional AI Advisory (strictly user-controlled, no LLM API wired).
- Self-contained package with zero third-party dependencies (100% Python stdlib).
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional, Tuple

from app.controller import ScanController
from app.engine import YaraEngine
from app.evidence import EvidenceBuilder, EvidenceTooLargeError
from app.explain import ExplanationController
from app.local_model import (
    ALLOWED_RUNTIMES,
    PROMPT_TEMPLATE_VERSION,
    EndpointValidationError,
    LocalModelAdapter,
    build_template_fallback,
    validate_loopback_endpoint,
)
from app.models import (
    DEFAULT_MODEL_OPTIONS,
    AiModelOption,
    AiSelectionPreference,
    ExplanationResult,
    ExplanationStatus,
    FileOutcome,
    FileResult,
    LocalModelConfig,
    ScanRequest,
    SessionState,
    TraversalError,
)
from app.results import ResultStore, export_snapshot_csv, export_snapshot_json
from app.rule_assistant import (
    RuleDraftAssistant,
    RuleDraftResult,
    RuleValidationReport,
    extract_safe_file_features,
)
from app.rule_loader import DEFAULT_RULE_FILE, PROJECT_ROOT, RuleFileSummary, inspect_rule_file
from app.skill_store import LessonValidationError, SkillStore
from app.theme import (
    FONT_MONO,
    FONT_SMALL,
    FONT_SMALL_BOLD,
    FONT_UI,
    PALETTE,
    apply_theme,
    make_card,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _format_size(byte_count: Optional[int]) -> str:
    if byte_count is None:
        return "—"
    if byte_count < 1024:
        return f"{byte_count} B"
    if byte_count < 1024 * 1024:
        return f"{byte_count / 1024:.1f} KB"
    return f"{byte_count / (1024 * 1024):.1f} MB"


def _escape_display(text: str) -> str:
    """Escape control characters for safe plain-text rendering."""
    return (
        text.replace("\r", "\\r")
        .replace("\x00", "\\x00")
        .replace("\t", "    ")
    )


class ModelChoiceDialog(tk.Toplevel):
    """User-facing dialog to enable/disable local AI and configure loopback runtime & model.

    Enforces literal loopback-only endpoint validation (`127.0.0.1` or `::1`)
    and provides a read-only local model probe (`/api/tags` or `/v1/models`).
    """

    def __init__(self, parent: tk.Misc, current: AiSelectionPreference) -> None:
        super().__init__(parent)
        self.title("Optional Local AI Model Configuration")
        self.transient(parent)
        self.resizable(False, False)
        self.configure(background=PALETTE["bg_app"])

        self.result: Optional[AiSelectionPreference] = None
        self._options_by_id: Dict[str, AiModelOption] = {
            opt.option_id: opt for opt in DEFAULT_MODEL_OPTIONS
        }
        self._destroyed = False

        self._enabled_var = tk.BooleanVar(value=current.enabled)
        initial_opt = (
            current.option_id
            if current.option_id in self._options_by_id and current.option_id != "none"
            else "ollama_qwen35_9b"
        )
        self._option_var = tk.StringVar(value=initial_opt)
        self._runtime_var = tk.StringVar(
            value=current.runtime_id if current.runtime_id in ALLOWED_RUNTIMES else "ollama"
        )
        self._endpoint_var = tk.StringVar(
            value=current.endpoint_url or "http://127.0.0.1:11434"
        )
        self._custom_name_var = tk.StringVar(value=current.custom_model_name)
        self._discovered_var = tk.StringVar(value="")
        self._probe_status_var = tk.StringVar(
            value="Click 'Refresh Local Models' to query installed models over loopback (read-only)."
        )
        self._note_var = tk.StringVar(value=current.user_note)

        self._build_ui()
        self._sync_fields()

        self.protocol("WM_DELETE_WINDOW", self._on_cancel)
        self.grab_set()
        self.update_idletasks()
        self._center_on_parent(parent)

    def _center_on_parent(self, parent: tk.Misc) -> None:
        try:
            px, py = parent.winfo_rootx(), parent.winfo_rooty()
            pw, ph = parent.winfo_width(), parent.winfo_height()
            w, h = self.winfo_reqwidth(), self.winfo_reqheight()
            self.geometry(f"+{max(20, px + (pw - w) // 2)}+{max(20, py + (ph - h) // 2)}")
        except tk.TclError:
            pass

    def _build_ui(self) -> None:
        outer = ttk.Frame(self, style="App.TFrame", padding=12)
        outer.pack(fill="both", expand=True)

        ttk.Label(
            outer,
            text=(
                "Optional AI is advisory only — never changes YARA rule results. "
                "Loopback-only policy: literal 127.0.0.1 or ::1 only (no cloud fallback)."
            ),
            style="AiStatusPill.TLabel",
            justify="left",
            wraplength=540,
        ).pack(fill="x", pady=(0, 8))

        ttk.Checkbutton(
            outer,
            text="Enable Optional Local AI Advisory Panel",
            variable=self._enabled_var,
            command=self._sync_fields,
        ).pack(anchor="w", pady=(0, 6))

        # Local Endpoint & Runtime Card
        ep_outer, ep_frame = make_card(outer, padx=10, pady=7)
        ep_outer.pack(fill="x", pady=(0, 8))

        ttk.Label(
            ep_frame,
            text="Local Runtime & Loopback Endpoint",
            style="CardBold.TLabel",
        ).pack(anchor="w", pady=(0, 4))

        rt_row = tk.Frame(ep_frame, background=PALETTE["bg_card"])
        rt_row.pack(fill="x", pady=(0, 4))
        ttk.Label(rt_row, text="Runtime:", style="Card.TLabel").pack(side="left")
        self._runtime_combo = ttk.Combobox(
            rt_row,
            textvariable=self._runtime_var,
            values=ALLOWED_RUNTIMES,
            state="readonly",
            width=11,
        )
        self._runtime_combo.pack(side="left", padx=(6, 10))
        self._runtime_combo.bind("<<ComboboxSelected>>", self._on_runtime_changed)

        ttk.Label(rt_row, text="Endpoint:", style="Card.TLabel").pack(side="left")
        self._endpoint_entry = ttk.Entry(rt_row, textvariable=self._endpoint_var, width=26)
        self._endpoint_entry.pack(side="left", fill="x", expand=True, padx=(6, 0))

        probe_row = tk.Frame(ep_frame, background=PALETTE["bg_card"])
        probe_row.pack(fill="x", pady=(2, 2))
        self._btn_probe = ttk.Button(
            probe_row,
            text="Refresh Models",
            style="Compact.TButton",
            command=self._on_probe_local_models,
        )
        self._btn_probe.pack(side="left")

        ttk.Label(probe_row, text="Installed:", style="CardMuted.TLabel").pack(
            side="left", padx=(8, 4)
        )
        self._discovered_combo = ttk.Combobox(
            probe_row,
            textvariable=self._discovered_var,
            values=(),
            state="disabled",
            width=24,
        )
        self._discovered_combo.pack(side="left", fill="x", expand=True)
        self._discovered_combo.bind("<<ComboboxSelected>>", self._on_discovered_selected)

        ttk.Label(
            ep_frame,
            textvariable=self._probe_status_var,
            style="CardMuted.TLabel",
            wraplength=520,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        # Model Selection Card
        card_outer, frame = make_card(outer, padx=10, pady=7)
        card_outer.pack(fill="x", pady=(0, 8))

        ttk.Label(
            frame,
            text="Select Local Model (Thinking Explicitly Disabled)",
            style="CardBold.TLabel",
        ).pack(anchor="w", pady=(0, 4))

        self._radio_buttons: List[ttk.Radiobutton] = []
        for opt in DEFAULT_MODEL_OPTIONS:
            if opt.option_id == "none":
                continue
            rb = ttk.Radiobutton(
                frame,
                text=f"{opt.display_name}  [{opt.category}]",
                value=opt.option_id,
                variable=self._option_var,
                command=self._on_preset_selected,
            )
            rb.pack(anchor="w", pady=(2, 0))
            self._radio_buttons.append(rb)
            ttk.Label(frame, text=f"    {opt.note}", style="CardMuted.TLabel").pack(
                anchor="w", pady=(0, 1)
            )

        custom_row = tk.Frame(frame, background=PALETTE["bg_card"])
        custom_row.pack(fill="x", pady=(6, 1))
        ttk.Label(custom_row, text="Custom model ID:", style="Card.TLabel").pack(side="left")
        self._custom_entry = ttk.Entry(custom_row, textvariable=self._custom_name_var, width=32)
        self._custom_entry.pack(side="left", fill="x", expand=True, padx=(8, 0))

        note_box = ttk.Frame(outer, style="App.TFrame")
        note_box.pack(fill="x", pady=(0, 10))
        ttk.Label(
            note_box,
            text="Optional note:",
            style="AppSubtitle.TLabel",
        ).pack(side="left", padx=(0, 6))
        self._note_entry = ttk.Entry(note_box, textvariable=self._note_var, width=42)
        self._note_entry.pack(side="left", fill="x", expand=True)

        btns = ttk.Frame(outer, style="App.TFrame")
        btns.pack(fill="x")
        ttk.Button(btns, text="Cancel", style="Compact.TButton", command=self._on_cancel).pack(
            side="right", padx=(6, 0)
        )
        ttk.Button(
            btns, text="Save Selection", style="Primary.TButton", command=self._on_save
        ).pack(side="right")

    def _on_preset_selected(self) -> None:
        opt = self._options_by_id.get(self._option_var.get())
        if opt is not None and opt.option_id != "external_custom":
            if opt.runtime_id in ALLOWED_RUNTIMES:
                self._runtime_var.set(opt.runtime_id)
            if opt.default_endpoint:
                self._endpoint_var.set(opt.default_endpoint)
        self._sync_fields()

    def _on_runtime_changed(self, _event: object) -> None:
        rt = self._runtime_var.get()
        cur_ep = self._endpoint_var.get().strip()
        if rt == "ollama" and cur_ep in ("", "http://127.0.0.1:8080"):
            self._endpoint_var.set("http://127.0.0.1:11434")
        elif rt == "llama.cpp" and cur_ep in ("", "http://127.0.0.1:11434"):
            self._endpoint_var.set("http://127.0.0.1:8080")

    def _on_discovered_selected(self, _event: object) -> None:
        chosen = self._discovered_var.get().strip()
        if not chosen:
            return
        # Match preset if available, otherwise switch to custom model ID.
        for opt in DEFAULT_MODEL_OPTIONS:
            if opt.model_id == chosen and opt.runtime_id == self._runtime_var.get():
                self._option_var.set(opt.option_id)
                self._sync_fields()
                return
        self._option_var.set("external_custom")
        self._custom_name_var.set(chosen)
        self._sync_fields()

    def _on_probe_local_models(self) -> None:
        endpoint = self._endpoint_var.get().strip()
        runtime = self._runtime_var.get().strip() or "ollama"
        try:
            validate_loopback_endpoint(endpoint, runtime)
        except EndpointValidationError as exc:
            self._probe_status_var.set(f"Blocked: {exc}")
            messagebox.showwarning("Invalid Loopback Endpoint", str(exc), parent=self)
            return

        self._btn_probe.configure(state="disabled")
        self._probe_status_var.set(f"Probing local {runtime} endpoint {endpoint} ...")

        def _worker() -> None:
            ok, models, msg = LocalModelAdapter.list_local_models(
                endpoint, runtime_id=runtime, timeout_sec=3.0
            )
            if not self._destroyed:
                try:
                    self.after(0, lambda: self._apply_probe_result(ok, models, msg))
                except tk.TclError:
                    pass

        threading.Thread(target=_worker, name="amt-local-model-probe", daemon=True).start()

    def _apply_probe_result(self, ok: bool, models: List[str], msg: str) -> None:
        if self._destroyed:
            return
        self._probe_status_var.set(msg)
        if ok and models:
            self._discovered_combo.configure(values=tuple(models), state="readonly")
            if not self._discovered_var.get() or self._discovered_var.get() not in models:
                self._discovered_var.set(models[0])
        else:
            self._discovered_combo.configure(values=(), state="disabled")
        self._sync_fields()

    def _sync_fields(self) -> None:
        enabled = self._enabled_var.get()
        state = "normal" if enabled else "disabled"
        for rb in self._radio_buttons:
            rb.configure(state=state)
        self._runtime_combo.configure(state="readonly" if enabled else "disabled")
        self._endpoint_entry.configure(state=state)
        self._btn_probe.configure(state=state)
        if not enabled:
            self._discovered_combo.configure(state="disabled")
        elif self._discovered_combo["values"]:
            self._discovered_combo.configure(state="readonly")
        custom_ok = enabled and self._option_var.get() == "external_custom"
        self._custom_entry.configure(state="normal" if custom_ok else "disabled")
        self._note_entry.configure(state=state)

    def _on_save(self) -> None:
        if not self._enabled_var.get():
            self.result = AiSelectionPreference(
                enabled=False,
                option_id="none",
                model_label="None (Disabled)",
            )
            self._destroyed = True
            self.destroy()
            return

        runtime_id = self._runtime_var.get().strip() or "ollama"
        endpoint_raw = self._endpoint_var.get().strip()
        try:
            normalized_endpoint = validate_loopback_endpoint(endpoint_raw, runtime_id)
        except EndpointValidationError as exc:
            messagebox.showwarning(
                "Loopback Endpoint Policy Violation",
                f"{exc}\n\nExample: http://127.0.0.1:11434 (Ollama) or http://127.0.0.1:8080 (llama.cpp)",
                parent=self,
            )
            return

        option_id = self._option_var.get()
        custom_name = self._custom_name_var.get().strip()
        if option_id == "external_custom" and not custom_name:
            messagebox.showwarning(
                "Model Name Required",
                "Please enter a custom local model ID or choose a preset option.",
                parent=self,
            )
            return

        opt = self._options_by_id.get(option_id)
        label = opt.display_name if opt is not None else custom_name
        resolved_model_id = (
            custom_name
            if option_id == "external_custom"
            else (opt.model_id if opt is not None and opt.model_id else label)
        )
        self.result = AiSelectionPreference(
            enabled=True,
            option_id=option_id,
            model_label=label,
            custom_model_name=custom_name,
            user_note=self._note_var.get().strip(),
            runtime_id=runtime_id,
            endpoint_url=normalized_endpoint,
            model_id=resolved_model_id,
        )
        self._destroyed = True
        self.destroy()

    def _on_cancel(self) -> None:
        self.result = None
        self._destroyed = True
        self.destroy()


class RuleAssistantDialog(tk.Toplevel):
    """v2 Human-in-the-Loop Rule Drafting, 3-Gate Validation/Backtest & Bounded Skill Dialog.

    Strict safety guarantees:
    - Model output NEVER writes directly to the active rule library.
    - Every candidate rule is staged to `rules/drafts/`, validated against compile/policy,
      target recall, and benign false-positive backtest, and merged ONLY after explicit
      human approval (with automatic backup & one-click rollback).
    - Layer 1 core skill is immutable; Layer 2 lessons (max 20) require explicit approval.
    """

    def __init__(
        self,
        parent: tk.Misc,
        *,
        rule_file_path: Path,
        model_config: LocalModelConfig,
        initial_target_file: str = "",
        on_rules_updated=None,
        assistant: Optional[RuleDraftAssistant] = None,
    ) -> None:
        super().__init__(parent)
        self.title("v2 Rule Draft & Bounded Skill Assistant (Human-in-the-Loop)")
        self.transient(parent)
        self.geometry("1120x740")
        self.minsize(920, 620)
        self.configure(background=PALETTE["bg_app"])

        self._rule_file_path = Path(rule_file_path)
        self._model_config = model_config
        self._on_rules_updated = on_rules_updated
        self._assistant = assistant or RuleDraftAssistant()
        self._destroyed = False
        self._draft_cancel_event: Optional[threading.Event] = None
        self._last_draft: Optional[RuleDraftResult] = None
        self._last_report: Optional[RuleValidationReport] = None

        default_benign = PROJECT_ROOT / "test_samples"
        self._target_var = tk.StringVar(value=initial_target_file)
        self._benign_dir_var = tk.StringVar(
            value=str(default_benign) if default_benign.exists() else ""
        )
        self._instruction_var = tk.StringVar(
            value="Draft a precise YARA rule for this file while avoiding false positives on ordinary files."
        )
        self._status_var = tk.StringVar(
            value=(
                f"Ready • Local {model_config.runtime_id}: {model_config.model_id} "
                f"({model_config.endpoint_url}) • Active rule file: {self._rule_file_path.name}"
            )
        )
        self._lesson_text_var = tk.StringVar(value="")
        self._lesson_cat_var = tk.StringVar(value="false_positive_reduction")
        self._skill_count_var = tk.StringVar(value="")

        self._build_ui()
        self._refresh_lessons_list()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.update_idletasks()
        self._center_on_parent(parent)

    def _center_on_parent(self, parent: tk.Misc) -> None:
        try:
            px, py = parent.winfo_rootx(), parent.winfo_rooty()
            pw, ph = parent.winfo_width(), parent.winfo_height()
            w, h = 1120, 740
            self.geometry(f"{w}x{h}+{max(20, px + (pw - w) // 2)}+{max(20, py + (ph - h) // 2)}")
        except tk.TclError:
            pass

    def _build_ui(self) -> None:
        outer = ttk.Frame(self, style="App.TFrame", padding=(12, 8, 12, 10))
        outer.pack(fill="both", expand=True)

        # Safety banner
        ttk.Label(
            outer,
            text=(
                "v2 Human-in-the-Loop Closed Loop: Local AI drafts to rules/drafts/ only → "
                "3-Gate Compile & Benign Backtest → Explicit Human Approval merges (with backup & rollback) "
                "→ Optional Bounded Skill Lesson (max 20)."
            ),
            style="AiStatusPill.TLabel",
            justify="left",
            wraplength=1060,
        ).pack(fill="x", pady=(0, 6))

        # Target & Benign Backtest Strip
        top_outer, top_card = make_card(outer, padx=10, pady=6)
        top_outer.pack(fill="x", pady=(0, 6))

        r1 = tk.Frame(top_card, background=PALETTE["bg_card"])
        r1.pack(fill="x", pady=(0, 4))
        ttk.Label(r1, text="Target File:", style="CardBold.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(r1, textvariable=self._target_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(r1, text="Browse", style="Compact.TButton", command=self._pick_target_file).pack(
            side="left", padx=(0, 10)
        )

        ttk.Label(r1, text="Benign Backtest Dir:", style="CardBold.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(r1, textvariable=self._benign_dir_var, width=28).pack(
            side="left", fill="x", expand=True, padx=(0, 4)
        )
        ttk.Button(r1, text="Browse", style="Compact.TButton", command=self._pick_benign_dir).pack(
            side="left"
        )

        ttk.Label(top_card, textvariable=self._status_var, style="CardMuted.TLabel").pack(anchor="w")

        # Main 2-column workspace
        paned = ttk.PanedWindow(outer, orient="horizontal", style="App.TPanedwindow")
        paned.pack(fill="both", expand=True, pady=(0, 6))

        # LEFT: Prompt + Candidate Rule Editor
        left_outer, left_card = make_card(paned, padx=10, pady=8)
        paned.add(left_outer, weight=5)

        lhdr = tk.Frame(left_card, background=PALETTE["bg_card"])
        lhdr.pack(fill="x", pady=(0, 5))
        ttk.Label(lhdr, text="1 · Draft / Refine YARA Rule", style="SectionHeader.TLabel").pack(side="left")
        ttk.Label(lhdr, text="Staged in rules/drafts/ (never auto-merged)", style="CardMuted.TLabel").pack(
            side="right"
        )

        prompt_row = tk.Frame(left_card, background=PALETTE["bg_card"])
        prompt_row.pack(fill="x", pady=(0, 5))
        ttk.Label(prompt_row, text="Instruction:", style="Card.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(prompt_row, textvariable=self._instruction_var).pack(
            side="left", fill="x", expand=True
        )

        act_row = tk.Frame(left_card, background=PALETTE["bg_card"])
        act_row.pack(fill="x", pady=(0, 6))
        self._btn_draft = ttk.Button(
            act_row,
            text="Draft / Refine with Local AI",
            style="Primary.TButton",
            command=self._start_draft,
        )
        self._btn_draft.pack(side="left", padx=(0, 4))
        self._btn_cancel_draft = ttk.Button(
            act_row,
            text="Cancel",
            style="Compact.TButton",
            command=self._cancel_draft,
            state="disabled",
        )
        self._btn_cancel_draft.pack(side="left", padx=(0, 6))
        self._btn_validate = ttk.Button(
            act_row,
            text="Validate & Backtest",
            style="Compact.TButton",
            command=self._run_validation,
        )
        self._btn_validate.pack(side="right")

        editor_wrap = tk.Frame(
            left_card,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground=PALETTE["border_soft"],
            bd=0,
        )
        editor_wrap.pack(fill="both", expand=True)
        self._rule_editor = tk.Text(
            editor_wrap,
            wrap="none",
            font=FONT_MONO,
            background="#FFFFFF",
            foreground=PALETTE["text_primary"],
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=8,
            undo=True,
        )
        ey = ttk.Scrollbar(editor_wrap, orient="vertical", command=self._rule_editor.yview)
        ex = ttk.Scrollbar(editor_wrap, orient="horizontal", command=self._rule_editor.xview)
        self._rule_editor.configure(yscrollcommand=ey.set, xscrollcommand=ex.set)
        self._rule_editor.grid(row=0, column=0, sticky="nsew")
        ey.grid(row=0, column=1, sticky="ns")
        ex.grid(row=1, column=0, sticky="ew")
        editor_wrap.rowconfigure(0, weight=1)
        editor_wrap.columnconfigure(0, weight=1)

        # RIGHT: Top Validation Report + Bottom Two-Layer Skill Store
        right_host = ttk.Frame(paned, style="App.TFrame")
        paned.add(right_host, weight=5)

        right_paned = ttk.PanedWindow(right_host, orient="vertical", style="App.TPanedwindow")
        right_paned.pack(fill="both", expand=True)

        # Right Top: 3-Gate Validation & Merge
        val_outer, val_card = make_card(right_paned, padx=10, pady=8)
        right_paned.add(val_outer, weight=5)

        vhdr = tk.Frame(val_card, background=PALETTE["bg_card"])
        vhdr.pack(fill="x", pady=(0, 5))
        ttk.Label(vhdr, text="2 · 3-Gate Validation & Human Approval", style="SectionHeader.TLabel").pack(
            side="left"
        )

        vwrap = tk.Frame(
            val_card,
            background=PALETTE["bg_evidence"],
            highlightthickness=1,
            highlightbackground=PALETTE["border_soft"],
            bd=0,
        )
        vwrap.pack(fill="both", expand=True, pady=(0, 6))
        self._report_text = tk.Text(
            vwrap,
            wrap="word",
            height=9,
            font=FONT_UI,
            background=PALETTE["bg_evidence"],
            foreground=PALETTE["text_primary"],
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=7,
            spacing1=2,
            spacing3=3,
            state="disabled",
        )
        self._report_text.tag_configure("ok", font=FONT_SMALL_BOLD, foreground=PALETTE["success"])
        self._report_text.tag_configure("warn", font=FONT_SMALL_BOLD, foreground=PALETTE["warning"])
        self._report_text.tag_configure("fail", font=FONT_SMALL_BOLD, foreground=PALETTE["danger"])
        self._report_text.tag_configure("heading", font=FONT_SMALL_BOLD, foreground=PALETTE["text_secondary"])
        self._report_text.tag_configure("body", font=FONT_UI, foreground=PALETTE["text_primary"])
        vscroll = ttk.Scrollbar(vwrap, orient="vertical", command=self._report_text.yview)
        self._report_text.configure(yscrollcommand=vscroll.set)
        self._report_text.pack(side="left", fill="both", expand=True)
        vscroll.pack(side="right", fill="y")

        merge_row = tk.Frame(val_card, background=PALETTE["bg_card"])
        merge_row.pack(fill="x")
        self._btn_merge = ttk.Button(
            merge_row,
            text="Approve & Merge to Rule File",
            style="Primary.TButton",
            command=self._on_approve_merge,
            state="disabled",
        )
        self._btn_merge.pack(side="left", padx=(0, 6))
        self._btn_rollback = ttk.Button(
            merge_row,
            text="Rollback Last Merge",
            style="Compact.TButton",
            command=self._on_rollback_merge,
        )
        self._btn_rollback.pack(side="left")

        # Right Bottom: Bounded Skill Store (Layer 2)
        sk_outer, sk_card = make_card(
            right_paned,
            bg=PALETTE["bg_ai_panel"],
            border=PALETTE["border_ai"],
            padx=10,
            pady=8,
        )
        right_paned.add(sk_outer, weight=4)

        shdr = tk.Frame(sk_card, background=PALETTE["bg_ai_panel"])
        shdr.pack(fill="x", pady=(0, 4))
        ttk.Label(shdr, text="3 · Bounded Skill Lessons", style="AiHeader.TLabel").pack(side="left")
        ttk.Label(shdr, textvariable=self._skill_count_var, style="AiMuted.TLabel").pack(side="right")

        list_wrap = tk.Frame(
            sk_card,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground="#F0DFB8",
            bd=0,
        )
        list_wrap.pack(fill="both", expand=True, pady=(0, 5))
        self._lessons_tree = ttk.Treeview(
            list_wrap,
            columns=("cat", "text"),
            show="headings",
            selectmode="browse",
            height=4,
            style="Results.Treeview",
        )
        self._lessons_tree.heading("cat", text="Category", anchor="w")
        self._lessons_tree.heading("text", text="Approved Lesson (Injected with Core Skill)", anchor="w")
        self._lessons_tree.column("cat", width=130, minwidth=90, stretch=False)
        self._lessons_tree.column("text", width=320, minwidth=180, stretch=True)
        ly = ttk.Scrollbar(list_wrap, orient="vertical", command=self._lessons_tree.yview)
        self._lessons_tree.configure(yscrollcommand=ly.set)
        self._lessons_tree.pack(side="left", fill="both", expand=True)
        ly.pack(side="right", fill="y")

        add_row = tk.Frame(sk_card, background=PALETTE["bg_ai_panel"])
        add_row.pack(fill="x", pady=(0, 4))
        ttk.Combobox(
            add_row,
            textvariable=self._lesson_cat_var,
            values=SkillStore.ALLOWED_CATEGORIES,
            state="readonly",
            width=20,
        ).pack(side="left", padx=(0, 4))
        ttk.Entry(add_row, textvariable=self._lesson_text_var).pack(
            side="left", fill="x", expand=True
        )

        sk_btns = tk.Frame(sk_card, background=PALETTE["bg_ai_panel"])
        sk_btns.pack(fill="x")
        ttk.Button(
            sk_btns,
            text="Approve Lesson to Skill",
            style="AiAction.TButton",
            command=self._on_approve_lesson,
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            sk_btns,
            text="Remove Selected",
            style="Compact.TButton",
            command=self._on_remove_lesson,
        ).pack(side="left")
        ttk.Button(
            sk_btns,
            text="Close",
            style="Compact.TButton",
            command=self._on_close,
        ).pack(side="right")

        self._render_report_placeholder()

    def _pick_target_file(self) -> None:
        chosen = filedialog.askopenfilename(title="Select Suspicious / Target File", parent=self)
        if chosen:
            self._target_var.set(chosen)

    def _pick_benign_dir(self) -> None:
        chosen = filedialog.askdirectory(title="Select Benign Baseline Folder for Backtest", parent=self)
        if chosen:
            self._benign_dir_var.set(chosen)

    def _render_report_placeholder(self) -> None:
        self._report_text.configure(state="normal")
        self._report_text.delete("1.0", "end")
        self._report_text.insert(
            "end",
            "1. Pick a target file (e.g., an undetected suspicious file) and click 'Draft / Refine with Local AI'.\n"
            "2. Review or edit the staged YARA rule on the left, then check all 3 automated gates here:\n"
            "   • Gate 1: Strict YARA syntax & includes=False policy compilation\n"
            "   • Gate 2: Target recall verification (confirms rule matches target file)\n"
            "   • Gate 3: Benign folder false-positive backtest\n"
            "3. Only after passing review, click 'Approve & Merge to Rule File'.",
            "body",
        )
        self._report_text.configure(state="disabled")

    def _start_draft(self) -> None:
        target_path = self._target_var.get().strip()
        if not target_path:
            messagebox.showwarning("Target File Required", "Please choose a target file first.", parent=self)
            return

        existing = inspect_rule_file(self._rule_file_path)
        try:
            features = extract_safe_file_features(
                target_path, existing_rule_names=existing.rule_names
            )
        except Exception as exc:
            messagebox.showerror("Feature Extraction Failed", str(exc), parent=self)
            return

        prev_draft = self._rule_editor.get("1.0", "end").strip()
        prev_feedback = ""
        if self._last_report is not None:
            fb_parts = []
            if not self._last_report.compiles_ok:
                fb_parts.append(f"Compile error: {self._last_report.compile_error}")
            if self._last_report.duplicate_rule_names:
                fb_parts.append(f"Duplicate rule names: {self._last_report.duplicate_rule_names}")
            if not self._last_report.matches_target:
                fb_parts.append("Previous draft did NOT match the target file.")
            if self._last_report.false_positives:
                fb_parts.append(
                    f"Previous draft caused false positives on benign files: {self._last_report.false_positives}"
                )
            prev_feedback = " | ".join(fb_parts)

        instruction = self._instruction_var.get().strip()
        cancel_ev = threading.Event()
        self._draft_cancel_event = cancel_ev

        self._btn_draft.configure(state="disabled")
        self._btn_cancel_draft.configure(state="normal")
        self._btn_merge.configure(state="disabled")
        self._status_var.set(
            f"Drafting rule via local {self._model_config.runtime_id} ({self._model_config.model_id})... "
            f"(extracted {len(features.distinct_strings)} bounded strings, entropy {features.byte_entropy})"
        )

        def _worker() -> None:
            res = self._assistant.draft_rule(
                features,
                instruction,
                self._model_config,
                previous_draft=prev_draft,
                previous_feedback=prev_feedback,
                cancel_event=cancel_ev,
            )
            if not self._destroyed:
                try:
                    self.after(0, lambda: self._on_draft_finished(res))
                except tk.TclError:
                    pass

        threading.Thread(target=_worker, name="amt-v2-rule-draft", daemon=True).start()

    def _cancel_draft(self) -> None:
        if self._draft_cancel_event is not None:
            self._draft_cancel_event.set()
        self._assistant.cancel_active_draft()
        self._status_var.set("Cancelling local model rule draft...")

    def _on_draft_finished(self, result: RuleDraftResult) -> None:
        if self._destroyed:
            return
        self._draft_cancel_event = None
        self._btn_draft.configure(state="normal")
        self._btn_cancel_draft.configure(state="disabled")
        self._last_draft = result

        if not result.ok:
            self._status_var.set(f"Draft failed ({result.status}, {result.latency_ms} ms): {result.status_detail}")
            self._report_text.configure(state="normal")
            self._report_text.delete("1.0", "end")
            self._report_text.insert("end", f"{result.status}\n", "fail")
            self._report_text.insert("end", f"{result.status_detail}\n", "body")
            self._report_text.configure(state="disabled")
            return

        self._rule_editor.delete("1.0", "end")
        self._rule_editor.insert("1.0", result.rule_code)
        if result.suggested_lesson:
            self._lesson_text_var.set(result.suggested_lesson)
        self._status_var.set(
            f"Draft '{result.rule_name}' ready ({result.latency_ms} ms) — staged to {result.draft_file_path}"
        )
        # Immediately run 3-gate automated validation & benign backtest!
        self._run_validation()

    def _run_validation(self) -> None:
        code = self._rule_editor.get("1.0", "end").strip()
        if not code:
            messagebox.showwarning("Empty Rule", "No YARA rule code in editor to validate.", parent=self)
            return

        report = self._assistant.validate_and_backtest(
            code,
            self._target_var.get().strip(),
            benign_dir=self._benign_dir_var.get().strip() or None,
            existing_rule_file=self._rule_file_path,
        )
        self._last_report = report
        self._render_validation_report(report)

        can_merge = report.compiles_ok and not report.duplicate_rule_names
        self._btn_merge.configure(state="normal" if can_merge else "disabled")

    def _render_validation_report(self, report: RuleValidationReport) -> None:
        self._report_text.configure(state="normal")
        self._report_text.delete("1.0", "end")

        # Gate 1
        self._report_text.insert("end", "Gate 1 · Compile & Policy: ", "heading")
        if report.compiles_ok and not report.duplicate_rule_names:
            self._report_text.insert(
                "end",
                f"PASS (rules: {', '.join(report.declared_rule_names)})\n",
                "ok",
            )
        elif not report.compiles_ok:
            self._report_text.insert("end", f"FAIL — {report.compile_error}\n", "fail")
        else:
            self._report_text.insert(
                "end",
                f"DUPLICATE NAME — {', '.join(report.duplicate_rule_names)} already exists\n",
                "fail",
            )

        # Gate 2
        self._report_text.insert("end", "Gate 2 · Target Recall: ", "heading")
        if report.matches_target:
            obs_ids = [
                f"{o.evidence_id}@{o.offset}"
                for m in report.target_matches
                for o in m.observations
            ]
            self._report_text.insert(
                "end",
                f"PASS — Matched target ({', '.join(obs_ids) or 'condition matched'})\n",
                "ok",
            )
        else:
            self._report_text.insert("end", "MISS — Rule did not match the selected target file\n", "warn")

        # Gate 3
        self._report_text.insert("end", "Gate 3 · Benign Backtest: ", "heading")
        if report.benign_files_tested == 0:
            self._report_text.insert("end", "SKIPPED (no benign baseline files scanned)\n", "warn")
        elif not report.false_positives:
            self._report_text.insert(
                "end",
                f"PASS — 0 false positives across {report.benign_files_tested} benign file(s) "
                f"(max {report.max_match_ms} ms)\n",
                "ok",
            )
        else:
            self._report_text.insert(
                "end",
                f"ALERT — {len(report.false_positives)} false positive(s) in {report.benign_files_tested} benign files: "
                f"{', '.join(report.false_positives[:5])}\n",
                "fail",
            )

        if report.warnings:
            self._report_text.insert("end", "\nWarnings:\n", "heading")
            for w in report.warnings:
                self._report_text.insert("end", f"• {w}\n", "body")

        if self._last_draft and self._last_draft.ok:
            self._report_text.insert("end", "\nModel Rationale:\n", "heading")
            self._report_text.insert("end", f"{self._last_draft.rationale}\n", "body")
            if self._last_draft.false_positive_risks:
                self._report_text.insert("end", "False-Positive Risks Noted:\n", "heading")
                for risk in self._last_draft.false_positive_risks:
                    self._report_text.insert("end", f"• {risk}\n", "body")

        self._report_text.configure(state="disabled")

    def _on_approve_merge(self) -> None:
        code = self._rule_editor.get("1.0", "end").strip()
        if not code:
            return
        # Always re-validate right before merging.
        self._run_validation()
        report = self._last_report
        if report is None or not report.compiles_ok or report.duplicate_rule_names:
            messagebox.showerror(
                "Cannot Merge Rule",
                "Rule failed compilation or has duplicate rule names.",
                parent=self,
            )
            return

        if not report.ready_to_approve:
            proceed = messagebox.askyesno(
                "Validation Warnings Present",
                "This rule either missed the target file or triggered benign false positives.\n"
                "Are you sure you want to merge it anyway?",
                parent=self,
            )
            if not proceed:
                return

        try:
            outcome = self._assistant.approve_and_merge_rule(
                code,
                target_rule_file=self._rule_file_path,
                approved_note=f"Approved via v2 Assistant ({self._model_config.model_id})",
            )
        except Exception as exc:
            messagebox.showerror("Merge Failed", str(exc), parent=self)
            return

        if self._on_rules_updated is not None:
            self._on_rules_updated()

        self._status_var.set(
            f"Merged {', '.join(outcome.added_rules)} into {outcome.rule_file.name} "
            f"(now {outcome.new_summary.rule_count} rules; backup saved)."
        )
        messagebox.showinfo(
            "Rule Merged Successfully",
            f"Added rule(s): {', '.join(outcome.added_rules)}\n"
            f"Active library: {outcome.rule_file.name} ({outcome.new_summary.rule_count} rules)\n"
            f"New Rule SHA-256: {outcome.new_summary.sha256}\n"
            f"Backup saved to: {outcome.backup_path}",
            parent=self,
        )

    def _on_rollback_merge(self) -> None:
        restored = self._assistant.rollback_last_merge(self._rule_file_path)
        if restored is None:
            messagebox.showinfo(
                "No Backup Available",
                "No previous rule backup snapshot was found in rules/backups/.",
                parent=self,
            )
            return
        if self._on_rules_updated is not None:
            self._on_rules_updated()
        self._status_var.set(f"Rolled back {self._rule_file_path.name} using backup {restored.name}.")
        messagebox.showinfo(
            "Rollback Complete",
            f"Restored {self._rule_file_path.name} from backup:\n{restored.name}",
            parent=self,
        )

    def _refresh_lessons_list(self) -> None:
        for iid in self._lessons_tree.get_children():
            self._lessons_tree.delete(iid)
        lessons = self._assistant.skill_store.load_lessons()
        self._skill_count_var.set(
            f"Layer 1 Core: Read-Only • Layer 2 Approved: {len(lessons)} / {self._assistant.skill_store.max_lessons}"
        )
        for item in lessons:
            self._lessons_tree.insert("", "end", iid=item.lesson_id, values=(item.category, item.text))

    def _on_approve_lesson(self) -> None:
        text = self._lesson_text_var.get().strip()
        cat = self._lesson_cat_var.get().strip() or "general"
        rule_ref = (
            self._last_draft.rule_name
            if self._last_draft and self._last_draft.rule_name
            else ""
        )
        try:
            saved = self._assistant.skill_store.approve_lesson(
                text, category=cat, rule_ref=rule_ref
            )
        except LessonValidationError as exc:
            messagebox.showwarning("Lesson Rejected", str(exc), parent=self)
            return

        self._lesson_text_var.set("")
        self._refresh_lessons_list()
        self._status_var.set(f"Approved lesson {saved.lesson_id} into Layer 2 bounded Skill Store.")

    def _on_remove_lesson(self) -> None:
        sel = self._lessons_tree.selection()
        if not sel:
            return
        if self._assistant.skill_store.remove_lesson(sel[0]):
            self._refresh_lessons_list()
            self._status_var.set(f"Removed lesson {sel[0]} (backup snapshot saved).")

    def _on_close(self) -> None:
        self._destroyed = True
        if self._draft_cancel_event is not None:
            self._draft_cancel_event.set()
        self._assistant.cancel_active_draft()
        self.destroy()


class MainWindow:
    """Primary Tkinter GUI implementing a clean, modern 3-step real file scanner."""

    POLL_INTERVAL_MS = 60

    def __init__(
        self,
        root: tk.Tk,
        *,
        explanation_controller: Optional[ExplanationController] = None,
        evidence_builder: Optional[EvidenceBuilder] = None,
    ) -> None:
        self.root = root
        self.root.title("AMT Rule-Based File Scanner — Optional Local AI")
        self.root.geometry("1280x840")
        self.root.minsize(1000, 680)

        YaraEngine.configure_limits_once()
        self.style = apply_theme(self.root)
        self.store = ResultStore(engine_version=YaraEngine.version_label())
        self._evidence_builder = evidence_builder or EvidenceBuilder()
        self._explanation_controller = explanation_controller or ExplanationController()
        self._scan_controller: Optional[ScanController] = None

        # Separate event queues (Section 4.2)
        self._scan_event_queue: "queue.Queue[Tuple[str, object]]" = queue.Queue(maxsize=128)
        self._terminal_queue: "queue.Queue[Tuple[SessionState, Optional[str]]]" = queue.Queue(maxsize=1)
        self._explanation_queue: "queue.Queue[ExplanationResult]" = queue.Queue(maxsize=32)

        # Lifecycle state
        self._session_counter: int = 0
        self._request_counter: int = 0
        self._closing: bool = False
        self._after_ids: Dict[str, Optional[str]] = {"poll": None}

        # Automatically bind local default rule file (`rules/default_rules.yar`)
        self._rule_summary: RuleFileSummary = inspect_rule_file(DEFAULT_RULE_FILE)

        # Tk Variables (clean empty target ready for any real file or folder)
        self.target_var = tk.StringVar(value="")
        self.rule_var = tk.StringVar(value=str(DEFAULT_RULE_FILE))
        self.rule_status_var = tk.StringVar(value="")
        self.max_mib_var = tk.StringVar(value="32")
        self.timeout_sec_var = tk.StringVar(value="5")

        self.status_pill_var = tk.StringVar(value="IDLE")
        self.activity_var = tk.StringVar(
            value="Ready. Choose any file or folder (all formats supported) and click Start Scan."
        )
        self.kpi_scanned_var = tk.StringVar(value="0 / 0")
        self.kpi_alerts_var = tk.StringVar(value="0")
        self.kpi_skipped_var = tk.StringVar(value="0")
        self.kpi_errors_var = tk.StringVar(value="0")

        self.filter_var = tk.StringVar(value="All files")
        self.selected_file_title_var = tk.StringVar(value="No file selected")
        self.selected_file_outcome_var = tk.StringVar(value="—")
        self.selected_file_size_var = tk.StringVar(value="")

        self.ai_enabled_var = tk.BooleanVar(value=False)
        self.ai_model_summary_var = tk.StringVar(value="Model: None (AI disabled)")
        self.ai_status_var = tk.StringVar(value="DISABLED")
        self.ai_provenance_var = tk.StringVar(value="Scanner works without AI")

        self.layout_mode_var = tk.StringVar(value="split")

        self._selected_result_id: Optional[str] = None

        self._build_menu()
        self._build_layout()
        self._refresh_rule_status_display()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self._refresh_all_views()
        self._schedule_poll()

    # ------------------------------------------------------------------
    # Menu & Clean 3-Step Layout
    # ------------------------------------------------------------------

    def _build_menu(self) -> None:
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="Select Target File...", command=self._choose_target_file)
        file_menu.add_command(label="Select Target Folder...", command=self._choose_target_folder)
        file_menu.add_command(label="Clear Results (Reset to IDLE)", command=self.reset_to_idle)
        file_menu.add_separator()
        file_menu.add_command(label="View Current Rule File...", command=self._show_rule_viewer_dialog)
        file_menu.add_command(label="Reload Rule File", command=self.reload_rule_file)
        file_menu.add_command(label="Change Rule File...", command=self._choose_rule_file)
        file_menu.add_command(label="Reset to Default Rule File", command=self._reset_default_rule_file)
        file_menu.add_command(
            label="Rule Draft & Skill Assistant (v2)...",
            command=self._open_rule_assistant_dialog,
        )
        file_menu.add_separator()
        file_menu.add_command(label="Export JSON...", command=self._export_json)
        file_menu.add_command(label="Export CSV (optional)...", command=self._export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="Quit", command=self.on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_radiobutton(
            label="Clean Split Workspace (Recommended)",
            variable=self.layout_mode_var,
            value="split",
            command=self._rebuild_workspace_layout,
        )
        view_menu.add_radiobutton(
            label="Stacked Layout (Figure 3)",
            variable=self.layout_mode_var,
            value="stacked",
            command=self._rebuild_workspace_layout,
        )
        view_menu.add_separator()
        view_menu.add_command(
            label="View Traversal Errors...",
            command=self._show_traversal_errors_dialog,
        )
        menubar.add_cascade(label="View", menu=view_menu)

        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="Quick Guide (How Each Section Works)", command=self._show_quick_guide)
        help_menu.add_command(label="About AMT File Scanner", command=self._show_about_dialog)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.configure(menu=menubar)

    def _build_layout(self) -> None:
        self._outer = ttk.Frame(self.root, style="App.TFrame", padding=(12, 8, 12, 8))
        self._outer.pack(fill="both", expand=True)

        # Compact Header Bar
        header = ttk.Frame(self._outer, style="App.TFrame")
        header.pack(fill="x", pady=(0, 6))

        ttk.Label(header, text="YARA", style="BrandBadge.TLabel").pack(side="left", padx=(0, 8))
        ttk.Label(header, text="Rule-Based File Scanner", style="AppTitle.TLabel").pack(side="left")
        ttk.Label(
            header,
            text="  Read-Only Inspection • Optional Local AI",
            style="AppSubtitle.TLabel",
        ).pack(side="left", pady=(2, 0))

        ttk.Button(
            header,
            text="Guide ?",
            style="Compact.TButton",
            command=self._show_quick_guide,
        ).pack(side="right")

        # STEP 1: Compact Target, Bound Rule Library & Scan Action
        self._build_step1_card(self._outer)

        # Compact Overview Dashboard (Status Pill + 4 KPI Tiles)
        self._build_overview_strip(self._outer)

        # Main Information Workspace (Step 2 File List + Step 3 Unified Inspector)
        self._workspace_host = ttk.Frame(self._outer, style="App.TFrame")
        self._workspace_host.pack(fill="both", expand=True, pady=(6, 6))
        self._build_workspace_panes()

        # Compact Footer & Local Export
        self._build_footer(self._outer)

    def _build_step1_card(self, parent: ttk.Frame) -> None:
        card_outer, card = make_card(parent, padx=10, pady=7)
        card_outer.pack(fill="x", pady=(0, 6))

        # Row 1: STEP 1 badge + Target input + compact action buttons
        row1 = tk.Frame(card, background=PALETTE["bg_card"])
        row1.pack(fill="x", pady=(0, 5))

        ttk.Label(row1, text="STEP 1", style="StepBadge.TLabel").pack(side="left", padx=(0, 6))
        ttk.Label(row1, text="Target:", style="CardBold.TLabel").pack(side="left", padx=(0, 6))
        self.target_entry = ttk.Entry(row1, textvariable=self.target_var)
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.btn_file = ttk.Button(
            row1, text="File", style="Compact.TButton", command=self._choose_target_file
        )
        self.btn_file.pack(side="left", padx=(0, 4))
        self.btn_folder = ttk.Button(
            row1, text="Folder", style="Compact.TButton", command=self._choose_target_folder
        )
        self.btn_folder.pack(side="left", padx=(0, 8))

        self.btn_start = ttk.Button(
            row1,
            text="Start Scan",
            style="Primary.TButton",
            command=self.start_scan,
        )
        self.btn_start.pack(side="left", padx=(0, 4))
        self.btn_cancel_scan = ttk.Button(
            row1,
            text="Cancel",
            style="Danger.TButton",
            command=self.cancel_scan,
        )
        self.btn_cancel_scan.pack(side="left")

        # Row 2: Slim inset strip for Bound Rule Library & Limits
        inset_outer, row2 = make_card(
            card,
            bg=PALETTE["bg_inset"],
            border=PALETTE["border_soft"],
            padx=8,
            pady=4,
        )
        inset_outer.pack(fill="x")

        ttk.Label(row2, text="Rules:", style="InsetMuted.TLabel").pack(side="left")
        self.rule_status_label = ttk.Label(
            row2,
            textvariable=self.rule_status_var,
            style="RuleOk.TLabel",
        )
        self.rule_status_label.pack(side="left", padx=(5, 8))

        self.btn_reload_rules = ttk.Button(
            row2,
            text="Reload",
            style="Compact.TButton",
            command=self.reload_rule_file,
        )
        self.btn_reload_rules.pack(side="left", padx=(0, 3))

        self.btn_view_rules = ttk.Button(
            row2,
            text="View",
            style="Compact.TButton",
            command=self._show_rule_viewer_dialog,
        )
        self.btn_view_rules.pack(side="left", padx=(0, 3))

        self.btn_change_rule = ttk.Button(
            row2,
            text="Change",
            style="Compact.TButton",
            command=self._choose_rule_file,
        )
        self.btn_change_rule.pack(side="left", padx=(0, 3))

        self.btn_rule_assistant = ttk.Button(
            row2,
            text="Rule Draft (v2)",
            style="Compact.TButton",
            command=self._open_rule_assistant_dialog,
        )
        self.btn_rule_assistant.pack(side="left")

        limits = tk.Frame(row2, background=PALETTE["bg_inset"])
        limits.pack(side="right")
        ttk.Label(limits, text="Max:", style="InsetMuted.TLabel").pack(side="left")
        self.max_mib_spin = ttk.Spinbox(
            limits, from_=1, to=512, textvariable=self.max_mib_var, width=4
        )
        self.max_mib_spin.pack(side="left", padx=(3, 2))
        ttk.Label(limits, text="MiB", style="InsetMuted.TLabel").pack(side="left", padx=(0, 8))

        ttk.Label(limits, text="Timeout:", style="InsetMuted.TLabel").pack(side="left")
        self.timeout_spin = ttk.Spinbox(
            limits, from_=1, to=120, textvariable=self.timeout_sec_var, width=3
        )
        self.timeout_spin.pack(side="left", padx=(3, 2))
        ttk.Label(limits, text="s", style="InsetMuted.TLabel").pack(side="left")

    def _build_overview_strip(self, parent: ttk.Frame) -> None:
        strip = ttk.Frame(parent, style="App.TFrame")
        strip.pack(fill="x")

        # Left Status Card
        status_outer, status_card = make_card(strip, padx=10, pady=5)
        status_outer.pack(side="left", fill="both", expand=True, padx=(0, 8))

        top_line = tk.Frame(status_card, background=PALETTE["bg_card"])
        top_line.pack(fill="x")
        self.status_pill_label = ttk.Label(
            top_line,
            textvariable=self.status_pill_var,
            style="StatusPillIdle.TLabel",
        )
        self.status_pill_label.pack(side="left")

        self.progressbar = ttk.Progressbar(
            top_line,
            style="Scan.Horizontal.TProgressbar",
            mode="indeterminate",
            length=120,
        )
        self.progressbar.pack(side="right", padx=(8, 0), pady=(3, 0))

        self.btn_traversal = ttk.Button(
            top_line,
            text="Traversal Errors (0)",
            style="Compact.TButton",
            command=self._show_traversal_errors_dialog,
        )
        self.btn_traversal.pack(side="right")

        ttk.Label(
            status_card,
            textvariable=self.activity_var,
            style="CardMuted.TLabel",
        ).pack(anchor="w", pady=(4, 0))

        # Right 4 Compact Accented KPI Stat Cards
        kpi_box = ttk.Frame(strip, style="App.TFrame")
        kpi_box.pack(side="right")

        self._kpi_scanned_lbl, self._kpi_scanned_bar = self._make_kpi_tile(
            kpi_box, self.kpi_scanned_var, "Scanned", PALETTE["accent"]
        )
        self._kpi_alerts_lbl, self._kpi_alerts_bar = self._make_kpi_tile(
            kpi_box, self.kpi_alerts_var, "Alerts", PALETTE["neutral_accent"]
        )
        self._kpi_skipped_lbl, self._kpi_skipped_bar = self._make_kpi_tile(
            kpi_box, self.kpi_skipped_var, "Skipped", PALETTE["neutral_accent"]
        )
        self._kpi_errors_lbl, self._kpi_errors_bar = self._make_kpi_tile(
            kpi_box, self.kpi_errors_var, "Errors", PALETTE["neutral_accent"], last=True
        )

    def _make_kpi_tile(
        self,
        parent: ttk.Frame,
        value_var: tk.StringVar,
        caption: str,
        accent_color: str,
        *,
        last: bool = False,
    ) -> Tuple[ttk.Label, tk.Frame]:
        outer = tk.Frame(
            parent,
            background=PALETTE["bg_kpi"],
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
        )
        outer.pack(side="left", fill="y", padx=(0, 0 if last else 6))

        accent_bar = tk.Frame(outer, background=accent_color, height=3)
        accent_bar.pack(fill="x", side="top")

        inner = tk.Frame(outer, background=PALETTE["bg_kpi"])
        inner.pack(fill="both", expand=True, padx=10, pady=(3, 4))

        val_lbl = ttk.Label(inner, textvariable=value_var, style="KpiValue.TLabel", anchor="center", width=5)
        val_lbl.pack()
        ttk.Label(inner, text=caption, style="KpiLabel.TLabel", anchor="center").pack()
        return val_lbl, accent_bar

    def _build_workspace_panes(self) -> None:
        for child in self._workspace_host.winfo_children():
            child.destroy()

        is_split = self.layout_mode_var.get() == "split"
        main_orient = "horizontal" if is_split else "vertical"

        self._workspace_paned = ttk.PanedWindow(
            self._workspace_host,
            orient=main_orient,
            style="App.TPanedwindow",
        )
        self._workspace_paned.pack(fill="both", expand=True)

        # STEP 2: Scan Results Table Card
        table_outer, table_card = make_card(self._workspace_paned, padx=10, pady=8)
        self._build_results_card(table_card)
        self._workspace_paned.add(table_outer, weight=4 if is_split else 2)

        # STEP 3: Right Inspector Container (Selected File Header + 3A Evidence + 3B Optional AI)
        inspector_host = ttk.Frame(self._workspace_paned, style="App.TFrame")
        self._workspace_paned.add(inspector_host, weight=6 if is_split else 4)

        # Compact Unified Selected File Summary Strip
        sel_outer, sel_bar = make_card(inspector_host, padx=10, pady=5)
        sel_outer.pack(fill="x", pady=(0, 6))
        ttk.Label(sel_bar, text="STEP 3", style="StepBadge.TLabel").pack(side="left")
        ttk.Label(
            sel_bar,
            textvariable=self.selected_file_title_var,
            style="FileTitle.TLabel",
        ).pack(side="left", padx=(8, 0))
        ttk.Label(
            sel_bar,
            textvariable=self.selected_file_size_var,
            style="CardMuted.TLabel",
        ).pack(side="right", padx=(8, 0))
        self.selected_outcome_pill = ttk.Label(
            sel_bar,
            textvariable=self.selected_file_outcome_var,
            style="StatusPillIdle.TLabel",
        )
        self.selected_outcome_pill.pack(side="right")

        self._inspector_paned = ttk.PanedWindow(
            inspector_host,
            orient="vertical",
            style="App.TPanedwindow",
        )
        self._inspector_paned.pack(fill="both", expand=True)

        ev_outer, ev_card = make_card(self._inspector_paned, padx=10, pady=8)
        self._build_evidence_card(ev_card)
        self._inspector_paned.add(ev_outer, weight=4)

        ai_outer, ai_card = make_card(
            self._inspector_paned,
            bg=PALETTE["bg_ai_panel"],
            border=PALETTE["border_ai"],
            padx=10,
            pady=8,
        )
        self._build_ai_card(ai_card)
        self._inspector_paned.add(ai_outer, weight=6)

        self.root.after(40, self._apply_balanced_sashes)

    def _apply_balanced_sashes(self) -> None:
        """Position paned sashes once geometry settles so every panel is clearly visible."""
        if self._closing:
            return
        try:
            self.root.update_idletasks()
            is_split = self.layout_mode_var.get() == "split"
            if is_split:
                total_w = self._workspace_paned.winfo_width()
                if total_w > 400:
                    self._workspace_paned.sashpos(0, int(total_w * 0.40))
            else:
                total_h = self._workspace_paned.winfo_height()
                if total_h > 300:
                    self._workspace_paned.sashpos(0, int(total_h * 0.30))

            insp_h = self._inspector_paned.winfo_height()
            if insp_h > 240:
                self._inspector_paned.sashpos(0, int(insp_h * 0.42))
        except tk.TclError:
            pass

    def _build_results_card(self, parent: tk.Frame) -> None:
        top = tk.Frame(parent, background=PALETTE["bg_card"])
        top.pack(fill="x", pady=(0, 6))

        ttk.Label(top, text="STEP 2", style="StepBadge.TLabel").pack(side="left")
        ttk.Label(top, text="  Scan Results", style="SectionHeader.TLabel").pack(side="left")

        filter_box = tk.Frame(top, background=PALETTE["bg_card"])
        filter_box.pack(side="right")
        self.filter_combo = ttk.Combobox(
            filter_box,
            textvariable=self.filter_var,
            values=(
                "All files",
                "Alerts (YARA_MATCH)",
                "No match (NO_MATCH)",
                "Skipped & Errors",
            ),
            state="readonly",
            width=17,
        )
        self.filter_combo.pack(side="left")
        self.filter_combo.bind("<<ComboboxSelected>>", lambda _e: self._rebuild_table_rows())

        tree_wrap = tk.Frame(
            parent,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground=PALETTE["border_soft"],
            bd=0,
        )
        tree_wrap.pack(fill="both", expand=True)

        columns = ("file", "outcome", "matches", "size")
        self.tree = ttk.Treeview(
            tree_wrap,
            columns=columns,
            show="headings",
            selectmode="browse",
            style="Results.Treeview",
            height=10,
        )
        self.tree.heading("file", text="File", anchor="w")
        self.tree.heading("outcome", text="Rule Outcome", anchor="w")
        self.tree.heading("matches", text="Hits", anchor="center")
        self.tree.heading("size", text="Size", anchor="e")

        self.tree.column("file", width=180, minwidth=120, anchor="w", stretch=True)
        self.tree.column("outcome", width=148, minwidth=118, anchor="w", stretch=False)
        self.tree.column("matches", width=42, minwidth=38, anchor="center", stretch=False)
        self.tree.column("size", width=66, minwidth=56, anchor="e", stretch=False)

        self.tree.tag_configure(FileOutcome.YARA_MATCH.value, background="#FEF3C7", foreground="#78350F")
        self.tree.tag_configure(FileOutcome.NO_MATCH.value, background="#FFFFFF", foreground=PALETTE["text_primary"])
        self.tree.tag_configure(FileOutcome.READ_ERROR.value, background="#FEE2E2", foreground="#7F1D1D")
        self.tree.tag_configure(FileOutcome.RULE_TIMEOUT.value, background="#FEE2E2", foreground="#7F1D1D")
        self.tree.tag_configure(FileOutcome.SCAN_ERROR.value, background="#FEE2E2", foreground="#7F1D1D")
        self.tree.tag_configure(FileOutcome.CHANGED_DURING_READ.value, background="#FFEDD5", foreground="#7C2D12")
        self.tree.tag_configure(FileOutcome.SKIPPED_SIZE_LIMIT.value, background="#F8FAFC", foreground="#475569")
        self.tree.tag_configure(FileOutcome.SKIPPED_POLICY.value, background="#F8FAFC", foreground="#475569")
        self.tree.tag_configure(FileOutcome.CANCELLED_BEFORE_SCAN.value, background="#F1F5F9", foreground="#475569")

        y_scroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(tree_wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        tree_wrap.rowconfigure(0, weight=1)
        tree_wrap.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self._on_row_selected)

    def _build_evidence_card(self, parent: tk.Frame) -> None:
        top = tk.Frame(parent, background=PALETTE["bg_card"])
        top.pack(fill="x", pady=(0, 5))

        ttk.Label(top, text="3A · Rule Evidence", style="SectionHeader.TLabel").pack(side="left")
        ttk.Label(
            top,
            text="Objective & immutable YARA output",
            style="CardMuted.TLabel",
        ).pack(side="right")

        text_wrap = tk.Frame(
            parent,
            background=PALETTE["bg_evidence"],
            highlightthickness=1,
            highlightbackground=PALETTE["border_soft"],
            bd=0,
        )
        text_wrap.pack(fill="both", expand=True)

        self.evidence_text = tk.Text(
            text_wrap,
            wrap="word",
            height=8,
            font=FONT_UI,
            background=PALETTE["bg_evidence"],
            foreground=PALETTE["text_primary"],
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=12,
            pady=8,
            spacing1=3,
            spacing2=2,
            spacing3=3,
            state="disabled",
        )
        self.evidence_text.tag_configure("label", font=FONT_SMALL_BOLD, foreground=PALETTE["text_secondary"])
        self.evidence_text.tag_configure("value", font=FONT_UI, foreground=PALETTE["text_primary"], lmargin1=8, lmargin2=14)
        self.evidence_text.tag_configure(
            "mono",
            font=FONT_MONO,
            foreground=PALETTE["text_primary"],
            background=PALETTE["bg_code"],
        )
        self.evidence_text.tag_configure("alert", font=FONT_SMALL_BOLD, foreground=PALETTE["warning"])
        self.evidence_text.tag_configure("error", font=FONT_SMALL_BOLD, foreground=PALETTE["danger"])
        self.evidence_text.tag_configure("muted", font=FONT_SMALL, foreground=PALETTE["text_muted"])

        scroll = ttk.Scrollbar(text_wrap, orient="vertical", command=self.evidence_text.yview)
        self.evidence_text.configure(yscrollcommand=scroll.set)
        self.evidence_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_ai_card(self, parent: tk.Frame) -> None:
        top = tk.Frame(parent, background=PALETTE["bg_ai_panel"])
        top.pack(fill="x", pady=(0, 5))

        ttk.Label(top, text="3B · Optional AI Advisory", style="AiHeader.TLabel").pack(side="left")
        ttk.Label(
            top,
            text="  (Not a malware verdict)",
            style="AiMuted.TLabel",
        ).pack(side="left")
        ttk.Label(
            top,
            textvariable=self.ai_status_var,
            style="AiStatusPill.TLabel",
        ).pack(side="right")

        # Compact control strip — small buttons so the explanation text gets maximum room
        ctrl_row = tk.Frame(parent, background=PALETTE["bg_ai_panel"])
        ctrl_row.pack(fill="x", pady=(0, 4))

        self.chk_ai_enable = ttk.Checkbutton(
            ctrl_row,
            text="Enable AI",
            variable=self.ai_enabled_var,
            style="Ai.TCheckbutton",
            command=self._on_ai_toggle_clicked,
        )
        self.chk_ai_enable.pack(side="left", padx=(0, 6))

        self.btn_choose_model = ttk.Button(
            ctrl_row,
            text="Model...",
            style="Compact.TButton",
            command=self._open_model_choice_dialog,
        )
        self.btn_choose_model.pack(side="left", padx=(0, 4))

        self.btn_template_fallback = ttk.Button(
            ctrl_row,
            text="Template",
            style="Compact.TButton",
            command=self.show_template_fallback,
        )
        self.btn_template_fallback.pack(side="left", padx=(0, 6))

        self.btn_cancel_explain = ttk.Button(
            ctrl_row,
            text="Cancel",
            style="Compact.TButton",
            command=self.cancel_explanation,
        )
        self.btn_cancel_explain.pack(side="right")

        self.btn_explain = ttk.Button(
            ctrl_row,
            text="Explain Alert",
            style="AiAction.TButton",
            command=self.request_explanation,
        )
        self.btn_explain.pack(side="right", padx=(0, 4))

        meta_row = tk.Frame(parent, background=PALETTE["bg_ai_panel"])
        meta_row.pack(fill="x", pady=(0, 5))
        ttk.Label(meta_row, textvariable=self.ai_model_summary_var, style="AiMuted.TLabel").pack(
            side="left"
        )
        ttk.Label(meta_row, textvariable=self.ai_provenance_var, style="AiMuted.TLabel").pack(
            side="right"
        )

        text_wrap = tk.Frame(
            parent,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground="#F0DFB8",
            bd=0,
        )
        text_wrap.pack(fill="both", expand=True)

        self.ai_text = tk.Text(
            text_wrap,
            wrap="word",
            height=10,
            font=FONT_UI,
            background="#FFFFFF",
            foreground=PALETTE["text_primary"],
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=12,
            pady=9,
            spacing1=3,
            spacing2=2,
            spacing3=4,
            state="disabled",
        )
        self.ai_text.tag_configure("heading", font=FONT_SMALL_BOLD, foreground=PALETTE["warning"])
        self.ai_text.tag_configure("body", font=FONT_UI, foreground=PALETTE["text_primary"])
        self.ai_text.tag_configure(
            "bullet",
            font=FONT_UI,
            foreground=PALETTE["text_primary"],
            lmargin1=14,
            lmargin2=26,
        )
        self.ai_text.tag_configure(
            "mono",
            font=FONT_MONO,
            foreground=PALETTE["accent"],
            background=PALETTE["accent_tint"],
        )
        self.ai_text.tag_configure("muted", font=FONT_SMALL, foreground=PALETTE["text_muted"])

        scroll = ttk.Scrollbar(text_wrap, orient="vertical", command=self.ai_text.yview)
        self.ai_text.configure(yscrollcommand=scroll.set)
        self.ai_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_footer(self, parent: ttk.Frame) -> None:
        footer = ttk.Frame(parent, style="App.TFrame")
        footer.pack(fill="x")

        ttk.Label(
            footer,
            text="Read-only inspection • NO_MATCH does not guarantee safety • Optional local loopback AI (advisory only)",
            style="Footer.TLabel",
        ).pack(side="left", pady=(2, 0))

        self.btn_export_csv = ttk.Button(
            footer,
            text="Export CSV",
            style="Compact.TButton",
            command=self._export_csv,
        )
        self.btn_export_csv.pack(side="right", padx=(4, 0))

        self.btn_export_json = ttk.Button(
            footer,
            text="Export JSON",
            style="Compact.TButton",
            command=self._export_json,
        )
        self.btn_export_json.pack(side="right")

    def _rebuild_workspace_layout(self) -> None:
        self._build_workspace_panes()
        self._rebuild_table_rows(preserve_selection=True)
        self._refresh_selected_detail_views()
        self._sync_control_states()

    # ------------------------------------------------------------------
    # Bound Default Rule File Management
    # ------------------------------------------------------------------

    def reload_rule_file(self) -> RuleFileSummary:
        """Re-read the currently bound rule file to auto-detect new rules & hash."""
        self._rule_summary = inspect_rule_file(self.rule_var.get().strip())
        self._refresh_rule_status_display()
        if self._rule_summary.readable and self._rule_summary.sha256:
            self.store.set_rule_sha256(self._rule_summary.sha256)
            self._refresh_evidence_pane()
        return self._rule_summary

    def _refresh_rule_status_display(self) -> None:
        summary = self._rule_summary
        filename = summary.path.name
        is_default = (
            summary.path.resolve() == DEFAULT_RULE_FILE.resolve()
            if summary.exists and DEFAULT_RULE_FILE.exists()
            else False
        )
        prefix = f"{filename} (default)" if is_default else filename
        self.rule_status_var.set(f"{prefix}  •  {summary.short_status}")
        if summary.readable and not summary.has_disallowed_includes:
            self.rule_status_label.configure(style="RuleOk.TLabel")
        else:
            self.rule_status_label.configure(style="RuleWarn.TLabel")

    def _choose_rule_file(self) -> None:
        if self.store.state.is_active:
            return
        selected = filedialog.askopenfilename(
            title="Select Local Reviewed YARA Rule File",
            initialdir=str(DEFAULT_RULE_FILE.parent) if DEFAULT_RULE_FILE.parent.exists() else None,
            filetypes=[("YARA Rules", "*.yar *.yara"), ("All Files", "*.*")],
        )
        if selected:
            self.rule_var.set(selected)
            self.reload_rule_file()

    def _reset_default_rule_file(self) -> None:
        if self.store.state.is_active:
            return
        self.rule_var.set(str(DEFAULT_RULE_FILE))
        self.reload_rule_file()

    def _open_rule_assistant_dialog(self) -> None:
        if self.store.state.is_active:
            messagebox.showinfo(
                "Scan Active",
                "Wait for the active scan to finish before drafting or merging rules.",
            )
            return
        initial_target = ""
        if self._selected_result_id is not None:
            item = self.store.get_file(self._selected_result_id)
            if item is not None and item.path_bytes_hex:
                try:
                    decoded = os.fsdecode(bytes.fromhex(item.path_bytes_hex))
                    if Path(decoded).is_file():
                        initial_target = decoded
                except Exception:
                    pass
        if not initial_target:
            cur_target = self.target_var.get().strip()
            if cur_target and Path(cur_target).is_file():
                initial_target = cur_target

        RuleAssistantDialog(
            self.root,
            rule_file_path=Path(self.rule_var.get().strip() or str(DEFAULT_RULE_FILE)),
            model_config=self._build_local_model_config(),
            initial_target_file=initial_target,
            on_rules_updated=self.reload_rule_file,
        )

    def _show_rule_viewer_dialog(self) -> None:
        summary = self.reload_rule_file()
        win = tk.Toplevel(self.root)
        win.title("Bound YARA Rule Library")
        win.transient(self.root)
        win.geometry("740x500")
        win.configure(background=PALETTE["bg_app"])

        outer = ttk.Frame(win, style="App.TFrame", padding=14)
        outer.pack(fill="both", expand=True)

        info_lines = [
            f"Rule File: {summary.path}",
            f"Status: {summary.short_status}",
            f"Detected Rules: {', '.join(summary.rule_names) if summary.rule_names else 'None'}",
            f"Rule SHA-256: {summary.sha256 or 'N/A'}",
            "Tip: Append new `rule Name { ... }` blocks to this file, save, then click Reload.",
        ]
        ttk.Label(
            outer,
            text="\n".join(info_lines),
            style="AppSubtitle.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

        content_frame = tk.Frame(
            outer,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            bd=0,
        )
        content_frame.pack(fill="both", expand=True)

        text_box = tk.Text(
            content_frame,
            wrap="none",
            font=FONT_MONO,
            background="#FFFFFF",
            foreground=PALETTE["text_primary"],
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=8,
        )
        y_scroll = ttk.Scrollbar(content_frame, orient="vertical", command=text_box.yview)
        text_box.configure(yscrollcommand=y_scroll.set)
        text_box.pack(side="left", fill="both", expand=True)
        y_scroll.pack(side="right", fill="y")

        if summary.readable:
            try:
                text_box.insert("1.0", summary.path.read_text(encoding="utf-8"))
            except OSError as exc:
                text_box.insert("1.0", f"Could not read file: {exc}")
        else:
            text_box.insert("1.0", f"Rule file unavailable: {summary.error_message}")
        text_box.configure(state="disabled")

        btn_row = ttk.Frame(outer, style="App.TFrame")
        btn_row.pack(fill="x", pady=(10, 0))
        ttk.Button(
            btn_row,
            text="Use Default File",
            command=lambda: (self._reset_default_rule_file(), win.destroy()),
        ).pack(side="left")
        ttk.Button(btn_row, text="Close", style="Primary.TButton", command=win.destroy).pack(
            side="right"
        )

    # ------------------------------------------------------------------
    # Target Pickers & Model Choice
    # ------------------------------------------------------------------

    def _choose_target_file(self) -> None:
        if self.store.state.is_active:
            return
        selected = filedialog.askopenfilename(title="Select Target File (Read-Only)")
        if selected:
            self.target_var.set(selected)

    def _choose_target_folder(self) -> None:
        if self.store.state.is_active:
            return
        selected = filedialog.askdirectory(title="Select Target Folder (Read-Only)")
        if selected:
            self.target_var.set(selected)

    def _on_ai_toggle_clicked(self) -> None:
        enabled = self.ai_enabled_var.get()
        current = self.store.ai_preference

        if not enabled:
            self._explanation_controller.cancel()
            self.store.invalidate_active_explanations(mark_cancelled=True)
            self.store.set_ai_preference(
                AiSelectionPreference(enabled=False, option_id="none", model_label="None (Disabled)")
            )
            self._refresh_ai_panel()
            self._sync_control_states()
            return

        if current.option_id != "none":
            updated = AiSelectionPreference(
                enabled=True,
                option_id=current.option_id,
                model_label=current.model_label,
                custom_model_name=current.custom_model_name,
                user_note=current.user_note,
                runtime_id=current.runtime_id or "ollama",
                endpoint_url=current.endpoint_url or "http://127.0.0.1:11434",
                model_id=current.model_id or current.effective_model_id,
                secret_ref=current.secret_ref,
            )
        else:
            default_opt = DEFAULT_MODEL_OPTIONS[1]
            updated = AiSelectionPreference(
                enabled=True,
                option_id=default_opt.option_id,
                model_label=default_opt.display_name,
                runtime_id=default_opt.runtime_id,
                endpoint_url=default_opt.default_endpoint,
                model_id=default_opt.model_id,
            )
        self.store.set_ai_preference(updated)
        self._refresh_ai_panel()
        self._sync_control_states()

    def _open_model_choice_dialog(self) -> None:
        dialog = ModelChoiceDialog(self.root, self.store.ai_preference)
        self.root.wait_window(dialog)
        if dialog.result is None:
            return

        if not dialog.result.enabled or self.store.has_active_explanation():
            self._explanation_controller.cancel()
            self.store.invalidate_active_explanations(mark_cancelled=True)

        self.store.set_ai_preference(dialog.result)
        self.ai_enabled_var.set(dialog.result.enabled)
        self._refresh_ai_panel()
        self._sync_control_states()

    # ------------------------------------------------------------------
    # Real Read-Only Scan Lifecycle (Block Diagram A)
    # ------------------------------------------------------------------

    def _validate_scan_inputs(self) -> Optional[Tuple[str, str, int, int, Optional[str]]]:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("Missing Target", "Please select a target file or folder.")
            return None

        summary = self.reload_rule_file()
        rule_path = str(summary.path)
        rule_sha = summary.sha256

        try:
            max_mib = int(self.max_mib_var.get().strip())
            if not (1 <= max_mib <= 512):
                raise ValueError
        except ValueError:
            messagebox.showwarning("Invalid Max Size", "Max size must be between 1 and 512 MiB.")
            return None
        try:
            timeout_sec = int(self.timeout_sec_var.get().strip())
            if not (1 <= timeout_sec <= 120):
                raise ValueError
        except ValueError:
            messagebox.showwarning("Invalid Timeout", "Timeout must be between 1 and 120 seconds.")
            return None

        return target, rule_path, max_mib * 1024 * 1024, timeout_sec, rule_sha

    def _clear_queues(self) -> None:
        for q in (self._scan_event_queue, self._terminal_queue, self._explanation_queue):
            while True:
                try:
                    q.get_nowait()
                except queue.Empty:
                    break

    def _cancel_timer(self, key: str) -> None:
        handle = self._after_ids.get(key)
        if handle is not None:
            try:
                self.root.after_cancel(handle)
            except tk.TclError:
                pass
            self._after_ids[key] = None

    def start_scan(self) -> None:
        """Start a real read-only YARA scan session on a background thread."""
        if self.store.state.is_active:
            return

        validated = self._validate_scan_inputs()
        if validated is None:
            return
        target, rule_path, max_bytes, timeout_sec, rule_sha = validated

        self._explanation_controller.cancel()
        self.store.invalidate_active_explanations(mark_cancelled=False)
        self._clear_queues()

        self._session_counter += 1
        session_id = f"scan-session-{self._session_counter:03d}"

        request = ScanRequest(
            session_id=session_id,
            target=target,
            rule_path=rule_path,
            max_bytes=max_bytes,
            match_timeout_sec=timeout_sec,
        )
        self.store.start_session(request, rule_sha256=rule_sha, demo_mode=False)
        self._selected_result_id = None

        self._refresh_all_views()
        self.progressbar.start(12)

        self._scan_controller = ScanController(
            request=request,
            scan_event_queue=self._scan_event_queue,
            terminal_queue=self._terminal_queue,
        )
        self._scan_controller.start()

    def cancel_scan(self) -> None:
        if not self.store.state.is_active:
            return
        if self._scan_controller is not None:
            self._scan_controller.request_cancel()
        self.store.set_state(
            SessionState.CANCELLING,
            current_path="Stopping scan and draining remaining results...",
        )
        self._refresh_overview_strip()
        self._sync_control_states()

    def reset_to_idle(self) -> None:
        if self.store.state.is_active:
            return
        self._explanation_controller.cancel()
        self.progressbar.stop()
        self._clear_queues()
        prior_pref = self.store.ai_preference
        self.store = ResultStore(engine_version=YaraEngine.version_label())
        self.store.set_ai_preference(prior_pref)
        self._selected_result_id = None
        self._refresh_all_views()

    # ------------------------------------------------------------------
    # Optional Local AI Advisory Lifecycle
    # ------------------------------------------------------------------

    def _build_local_model_config(self) -> LocalModelConfig:
        pref = self.store.ai_preference
        return LocalModelConfig(
            runtime_id=pref.runtime_id or "ollama",
            endpoint_url=pref.endpoint_url or "http://127.0.0.1:11434",
            model_id=pref.effective_model_id or "qwen3.5:9b",
            prompt_template_version=PROMPT_TEMPLATE_VERSION,
            secret_ref=pref.secret_ref,
        )

    def _enqueue_explanation_result(self, result: ExplanationResult) -> None:
        if self._closing:
            return
        try:
            self._explanation_queue.put_nowait(result)
        except queue.Full:
            pass

    def request_explanation(self) -> None:
        if not self._can_request_explanation() or self._selected_result_id is None:
            return
        file_result = self.store.get_file(self._selected_result_id)
        if file_result is None or file_result.status != FileOutcome.YARA_MATCH:
            return

        self._request_counter += 1
        request_id = f"req-{self._request_counter:04d}"
        session_id = self.store.session_id
        config = self._build_local_model_config()
        snapshot = self.store.snapshot()

        try:
            pack = self._evidence_builder.build(file_result, snapshot, request_id)
        except EvidenceTooLargeError as exc:
            too_large = ExplanationResult(
                request_id=request_id,
                session_id=session_id,
                result_id=file_result.result_id,
                status=ExplanationStatus.INPUT_TOO_LARGE,
                model_id=config.model_id,
                timestamp=_utc_now_iso(),
                is_template_fallback=False,
                is_demo_preview=False,
                status_detail=f"{exc} Model was not invoked; rule outcome unchanged.",
                latency_ms=0,
                runtime_id=config.runtime_id,
                prompt_template_version=config.prompt_template_version,
                settings=config.safe_settings_dict(),
            )
            self.store.set_static_advisory(file_result.result_id, too_large)
            self._refresh_ai_panel()
            self._sync_control_states()
            return

        pending = ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.PENDING,
            model_id=config.model_id,
            timestamp=_utc_now_iso(),
            is_template_fallback=False,
            is_demo_preview=False,
            status_detail=f"Prepared bounded EvidencePack ({pack.evidence_byte_size} B); starting worker...",
            evidence_hash=pack.evidence_hash,
            runtime_id=config.runtime_id,
            prompt_template_version=config.prompt_template_version,
            settings=config.safe_settings_dict(),
            omissions=pack.omissions,
        )
        if not self.store.register_explanation_request(file_result.result_id, request_id, pending):
            return

        started = self._explanation_controller.start(
            pack,
            config,
            self._enqueue_explanation_result,
        )
        if not started:
            self.store.invalidate_active_explanations(mark_cancelled=False)
            return

        self._refresh_ai_panel()
        self._sync_control_states()

    def show_template_fallback(self) -> None:
        """Display static predefined rule template (non-AI) for the selected YARA_MATCH."""
        if not self._can_show_template_fallback() or self._selected_result_id is None:
            return
        file_result = self.store.get_file(self._selected_result_id)
        if file_result is None or file_result.status != FileOutcome.YARA_MATCH:
            return

        self._request_counter += 1
        request_id = f"tpl-{self._request_counter:04d}"
        snapshot = self.store.snapshot()
        try:
            pack = self._evidence_builder.build(file_result, snapshot, request_id)
            fallback = build_template_fallback(pack)
        except EvidenceTooLargeError as exc:
            fallback = ExplanationResult(
                request_id=request_id,
                session_id=snapshot.session_id,
                result_id=file_result.result_id,
                status=ExplanationStatus.INPUT_TOO_LARGE,
                model_id="Predefined Rule Template (No AI)",
                timestamp=_utc_now_iso(),
                is_template_fallback=True,
                is_demo_preview=False,
                status_detail=str(exc),
                latency_ms=0,
                runtime_id="static-template",
            )
        self.store.set_static_advisory(file_result.result_id, fallback)
        self._refresh_ai_panel()
        self._sync_control_states()

    def cancel_explanation(self) -> None:
        if not self.store.has_active_explanation() and not self._explanation_controller.is_active:
            return
        self._explanation_controller.cancel()
        self.store.invalidate_active_explanations(mark_cancelled=True)
        self._refresh_ai_panel()
        self._sync_control_states()

    def _can_show_template_fallback(self) -> bool:
        if not self.store.state.is_finalized:
            return False
        if self.store.has_active_explanation():
            return False
        if self._selected_result_id is None:
            return False
        selected = self.store.get_file(self._selected_result_id)
        return selected is not None and selected.status == FileOutcome.YARA_MATCH

    def _can_request_explanation(self) -> bool:
        if not self.store.state.is_finalized:
            return False
        if not self.store.ai_preference.enabled:
            return False
        if self.store.has_active_explanation():
            return False
        if self._selected_result_id is None:
            return False
        selected = self.store.get_file(self._selected_result_id)
        return selected is not None and selected.status == FileOutcome.YARA_MATCH

    # ------------------------------------------------------------------
    # Event Polling Loop (Tk Main Thread Only)
    # ------------------------------------------------------------------

    def _schedule_poll(self) -> None:
        if self._closing:
            return
        self._after_ids["poll"] = self.root.after(self.POLL_INTERVAL_MS, self.poll_events)

    def poll_events(self) -> None:
        self._after_ids["poll"] = None
        if self._closing:
            return

        scan_changed = False
        ai_changed = False

        for _ in range(16):
            try:
                kind, payload = self._scan_event_queue.get_nowait()
            except queue.Empty:
                break

            if kind == "rule_sha256":
                self.store.set_rule_sha256(str(payload))
                scan_changed = True
            elif kind == "state":
                new_state, path_msg = payload  # type: ignore[misc]
                self.store.set_state(new_state, current_path=path_msg)
                scan_changed = True
            elif kind == "discovered":
                self.store.record_discovered(str(payload))
                scan_changed = True
            elif kind == "file":
                self.store.append_file(payload)  # type: ignore[arg-type]
                scan_changed = True
            elif kind == "traversal":
                self.store.append_traversal(payload)  # type: ignore[arg-type]
                scan_changed = True

        if self._scan_event_queue.empty():
            try:
                terminal_state, fatal_err = self._terminal_queue.get_nowait()
            except queue.Empty:
                terminal_state = None
                fatal_err = None

            if terminal_state is not None:
                self.progressbar.stop()
                if terminal_state == SessionState.COMPLETED:
                    note = "Scan finished. Click any file below to inspect its rule evidence."
                elif terminal_state == SessionState.CANCELLED:
                    note = "Scan cancelled by user. Partial results remain available below."
                else:
                    note = fatal_err or "Scan failed."
                self.store.set_state(terminal_state, current_path=note, fatal_error=fatal_err)
                # Auto-select first YARA_MATCH (or first file) so evidence is visible immediately.
                if self._selected_result_id is None:
                    snap_now = self.store.snapshot()
                    first_match = next(
                        (f.result_id for f in snap_now.file_results if f.status == FileOutcome.YARA_MATCH),
                        None,
                    )
                    if first_match is not None:
                        self._selected_result_id = first_match
                    elif snap_now.file_results:
                        self._selected_result_id = snap_now.file_results[0].result_id
                scan_changed = True

        for _ in range(8):
            try:
                explanation = self._explanation_queue.get_nowait()
            except queue.Empty:
                break
            if self.store.apply_explanation(explanation):
                ai_changed = True

        if scan_changed:
            self._refresh_overview_strip()
            self._rebuild_table_rows(preserve_selection=True)
            self._refresh_selected_detail_views()
            self._sync_control_states()
        elif ai_changed:
            self._refresh_ai_panel()
            self._sync_control_states()

        self._schedule_poll()

    # ------------------------------------------------------------------
    # Rendering Helpers
    # ------------------------------------------------------------------

    def _refresh_all_views(self) -> None:
        self._refresh_overview_strip()
        self._rebuild_table_rows(preserve_selection=True)
        self._refresh_selected_detail_views()
        self._sync_control_states()

    def _refresh_overview_strip(self) -> None:
        snap = self.store.snapshot()
        c = snap.counters

        self.status_pill_var.set(snap.state.value)
        pill_style = {
            SessionState.IDLE: "StatusPillIdle.TLabel",
            SessionState.VALIDATING: "StatusPillActive.TLabel",
            SessionState.SCANNING: "StatusPillActive.TLabel",
            SessionState.CANCELLING: "StatusPillWarn.TLabel",
            SessionState.COMPLETED: "StatusPillDone.TLabel",
            SessionState.CANCELLED: "StatusPillWarn.TLabel",
            SessionState.FAILED: "StatusPillFail.TLabel",
        }[snap.state]
        self.status_pill_label.configure(style=pill_style)

        if snap.current_path:
            self.activity_var.set(_escape_display(snap.current_path))
        else:
            self.activity_var.set("Ready. Pick a target file or folder and click Start Scan.")

        self.kpi_scanned_var.set(f"{c.processed} / {c.discovered}")
        self.kpi_alerts_var.set(str(c.matches))
        self.kpi_skipped_var.set(str(c.skipped + c.cancelled))
        self.kpi_errors_var.set(str(c.errors))

        self._kpi_alerts_lbl.configure(
            style="KpiValueAlert.TLabel" if c.matches > 0 else "KpiValue.TLabel"
        )
        self._kpi_alerts_bar.configure(
            background=PALETTE["warning_accent"] if c.matches > 0 else PALETTE["neutral_accent"]
        )
        self._kpi_errors_lbl.configure(
            style="KpiValueError.TLabel" if c.errors > 0 else "KpiValue.TLabel"
        )
        self._kpi_errors_bar.configure(
            background=PALETTE["danger_accent"] if c.errors > 0 else PALETTE["neutral_accent"]
        )

        self.btn_traversal.configure(
            text=f"Traversal Errors ({c.traversal_errors})",
            state="normal" if c.traversal_errors > 0 else "disabled",
        )

    def _matches_filter(self, item: FileResult) -> bool:
        mode = self.filter_var.get()
        if mode == "Alerts (YARA_MATCH)":
            return item.status == FileOutcome.YARA_MATCH
        if mode == "No match (NO_MATCH)":
            return item.status == FileOutcome.NO_MATCH
        if mode == "Skipped & Errors":
            return item.status not in (FileOutcome.YARA_MATCH, FileOutcome.NO_MATCH)
        return True

    def _rebuild_table_rows(self, preserve_selection: bool = True) -> None:
        prev_selected = self._selected_result_id if preserve_selection else None
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        snap = self.store.snapshot()
        visible_ids: List[str] = []
        for item in snap.file_results:
            if not self._matches_filter(item):
                continue
            visible_ids.append(item.result_id)
            self.tree.insert(
                "",
                "end",
                iid=item.result_id,
                values=(
                    _escape_display(item.display_path),
                    item.status.value,
                    item.match_count if item.match_count > 0 else "—",
                    _format_size(item.byte_count),
                ),
                tags=(item.status.value,),
            )

        if prev_selected and prev_selected in visible_ids:
            self.tree.selection_set(prev_selected)
            self.tree.focus(prev_selected)
            self._selected_result_id = prev_selected
        elif prev_selected and prev_selected not in visible_ids:
            self._selected_result_id = None

    def _on_row_selected(self, _event: object) -> None:
        selected = self.tree.selection()
        self._selected_result_id = selected[0] if selected else None
        self._refresh_selected_detail_views()
        self._sync_control_states()

    def _refresh_selected_detail_views(self) -> None:
        self._refresh_evidence_pane()
        self._refresh_ai_panel()

    def _refresh_evidence_pane(self) -> None:
        snap = self.store.snapshot()
        item = (
            self.store.get_file(self._selected_result_id)
            if self._selected_result_id is not None
            else None
        )

        self.evidence_text.configure(state="normal")
        self.evidence_text.delete("1.0", "end")

        if item is None:
            self.selected_file_title_var.set("No file selected")
            self.selected_file_outcome_var.set("IDLE")
            self.selected_file_size_var.set("")
            self.selected_outcome_pill.configure(style="StatusPillIdle.TLabel")

            if snap.fatal_error:
                self.evidence_text.insert("end", "Session Error: ", "error")
                self.evidence_text.insert("end", f"{snap.fatal_error}\n\n", "value")
            self.evidence_text.insert(
                "end",
                "Select any file from Step 2 (Scan Results) to view its YARA rule matches, "
                "file/rule SHA-256 hashes, and recorded warnings.",
                "muted",
            )
            self.evidence_text.configure(state="disabled")
            return

        # Update Unified Selected File Header
        self.selected_file_title_var.set(_escape_display(item.display_path))
        self.selected_file_outcome_var.set(item.status.value)
        self.selected_file_size_var.set(_format_size(item.byte_count))

        if item.status == FileOutcome.YARA_MATCH:
            self.selected_outcome_pill.configure(style="StatusPillWarn.TLabel")
        elif item.status == FileOutcome.NO_MATCH:
            self.selected_outcome_pill.configure(style="StatusPillDone.TLabel")
        elif item.status in (FileOutcome.READ_ERROR, FileOutcome.RULE_TIMEOUT, FileOutcome.SCAN_ERROR):
            self.selected_outcome_pill.configure(style="StatusPillFail.TLabel")
        else:
            self.selected_outcome_pill.configure(style="StatusPillIdle.TLabel")

        self.evidence_text.insert("end", "File SHA-256:  ", "label")
        self.evidence_text.insert(
            "end",
            f" {item.sha256 or 'Not hashed (file skipped or unreadable)'} \n",
            "mono",
        )
        self.evidence_text.insert("end", "Rule SHA-256:  ", "label")
        self.evidence_text.insert(
            "end",
            f" {snap.rule_sha256 or 'Not available'} \n",
            "mono",
        )

        if item.rule_matches:
            self.evidence_text.insert("end", "\nMatched Rules & Observations\n", "label")
            for m in item.rule_matches:
                tags_str = f"  [{', '.join(m.tags)}]" if m.tags else ""
                self.evidence_text.insert("end", f"• {m.rule}", "alert")
                self.evidence_text.insert("end", f" (namespace: {m.namespace}){tags_str}\n", "muted")
                if m.description:
                    self.evidence_text.insert("end", f"  {_escape_display(m.description)}\n", "value")
                for obs in m.observations:
                    off = f"offset {obs.offset}" if obs.offset is not None else "offset N/A"
                    trunc = " [truncated]" if obs.truncated else ""
                    self.evidence_text.insert("end", f"  {obs.evidence_id}: ", "label")
                    self.evidence_text.insert(
                        "end",
                        f" {obs.source_type} @ {off} -> \"{_escape_display(obs.escaped_value)}\"{trunc} \n",
                        "mono",
                    )

        if item.warnings:
            self.evidence_text.insert("end", "\nWarnings\n", "label")
            for w in item.warnings:
                self.evidence_text.insert("end", f"• {_escape_display(w)}\n", "value")

        if item.error_detail:
            self.evidence_text.insert("end", "\nDetail: ", "error")
            self.evidence_text.insert("end", f"{_escape_display(item.error_detail)}\n", "value")

        if item.status == FileOutcome.NO_MATCH:
            self.evidence_text.insert(
                "end",
                "\nNo rules matched this file. Note: NO_MATCH does not guarantee that a file is safe.",
                "muted",
            )

        self.evidence_text.configure(state="disabled")

    def _refresh_ai_panel(self) -> None:
        pref = self.store.ai_preference
        self.ai_enabled_var.set(pref.enabled)
        self.ai_model_summary_var.set(
            "Model: None (disabled by user)"
            if not pref.enabled
            else f"Model: {pref.effective_model_name}"
        )

        selected = (
            self.store.get_file(self._selected_result_id)
            if self._selected_result_id is not None
            else None
        )
        explanation = (
            self.store.get_explanation(self._selected_result_id)
            if self._selected_result_id is not None
            else None
        )

        self.ai_text.configure(state="normal")
        self.ai_text.delete("1.0", "end")

        if explanation is not None:
            self.ai_status_var.set(explanation.status.value)
            latency = f"{explanation.latency_ms} ms" if explanation.latency_ms is not None else "—"
            if explanation.is_template_fallback:
                mode_tag = "Rule Template (Non-AI)"
            elif explanation.is_demo_preview:
                mode_tag = "UI Demo Preview"
            else:
                rt = explanation.runtime_id or pref.runtime_id or "local"
                mode_tag = f"Local AI ({rt})"
            ev_tag = f" • ev:{explanation.evidence_hash[:8]}" if explanation.evidence_hash else ""
            self.ai_provenance_var.set(f"{explanation.request_id} • {latency} • {mode_tag}{ev_tag}")

            if explanation.status == ExplanationStatus.COMPLETED:
                self._insert_ai_field("Summary", explanation.summary or "(empty)")
                ids_str = ", ".join(explanation.supporting_evidence_ids) or "None cited"
                self._insert_ai_field("Supporting Evidence IDs", f" {ids_str} ", mono=True)
                self._insert_ai_bullets("Benign / Normal Alternatives", explanation.benign_alternatives)
                self._insert_ai_bullets("Missing Information", explanation.missing_information)
                self._insert_ai_field(
                    "Uncertainty",
                    f"{explanation.uncertainty.value} (controlled label — not a malware probability)",
                )
                if explanation.omissions:
                    self._insert_ai_bullets("Evidence Omissions", explanation.omissions)
            else:
                self.ai_text.insert("end", f"{explanation.status.value}\n", "heading")
                self.ai_text.insert("end", f"{explanation.status_detail}\n\n", "body")
                self.ai_text.insert(
                    "end",
                    "YARA rule results in Step 2 and Step 3A remain completely unchanged. "
                    "Click 'Template' anytime for a static non-AI rule summary.",
                    "muted",
                )
        else:
            if not pref.enabled:
                self.ai_status_var.set(ExplanationStatus.DISABLED.value)
                self.ai_provenance_var.set("Scanner works without AI")
                self.ai_text.insert("end", "AI Advisory is currently turned OFF.\n", "heading")
                self.ai_text.insert(
                    "end",
                    "Turn on 'Enable AI' or click 'Model...' to use a local loopback model "
                    "(default: qwen3.5:9b via Ollama), or click 'Template' for a static summary.",
                    "muted",
                )
            else:
                self.ai_status_var.set(ExplanationStatus.NOT_REQUESTED.value)
                ep_label = pref.endpoint_url or "http://127.0.0.1:11434"
                self.ai_provenance_var.set(f"Local {pref.runtime_id} • {ep_label}")
                if not self.store.state.is_finalized:
                    msg = "Waiting for scan to finish before enabling alert explanations."
                elif selected is None:
                    msg = "Select a YARA_MATCH file in Step 2, then click 'Explain Alert'."
                elif selected.status != FileOutcome.YARA_MATCH:
                    msg = (
                        f"Selected file is {selected.status.value}. "
                        "Explanations are offered for YARA_MATCH alerts only."
                    )
                else:
                    msg = (
                        f"Ready for '{_escape_display(selected.display_path)}'. "
                        f"Click 'Explain Alert' to query local {pref.runtime_id} ({pref.effective_model_name})."
                    )
                self.ai_text.insert("end", "No explanation requested yet.\n", "heading")
                self.ai_text.insert("end", msg, "body")

        self.ai_text.configure(state="disabled")

    def _insert_ai_field(self, title: str, text: str, *, mono: bool = False) -> None:
        self.ai_text.insert("end", f"{title}: ", "heading")
        self.ai_text.insert("end", _escape_display(text) + "\n", "mono" if mono else "body")

    def _insert_ai_bullets(self, title: str, items: Tuple[str, ...]) -> None:
        self.ai_text.insert("end", f"{title}:\n", "heading")
        if not items:
            self.ai_text.insert("end", "• None listed\n", "muted")
            return
        for entry in items:
            self.ai_text.insert("end", f"• {_escape_display(entry)}\n", "bullet")

    def _sync_control_states(self) -> None:
        state = self.store.state
        scan_active = state.is_active
        ai_active = self.store.has_active_explanation()

        input_state = "disabled" if scan_active else "normal"
        for widget in (
            self.target_entry,
            self.btn_file,
            self.btn_folder,
            self.btn_reload_rules,
            self.btn_change_rule,
            self.btn_rule_assistant,
            self.max_mib_spin,
            self.timeout_spin,
            self.btn_start,
        ):
            widget.configure(state=input_state)

        self.btn_cancel_scan.configure(
            state="normal" if state in (SessionState.VALIDATING, SessionState.SCANNING) else "disabled"
        )
        self.btn_explain.configure(
            state="normal" if self._can_request_explanation() else "disabled"
        )
        self.btn_template_fallback.configure(
            state="normal" if self._can_show_template_fallback() else "disabled"
        )
        self.btn_cancel_explain.configure(state="normal" if ai_active else "disabled")

        export_state = "normal" if (state.is_finalized and not ai_active) else "disabled"
        self.btn_export_json.configure(state=export_state)
        self.btn_export_csv.configure(state=export_state)

    # ------------------------------------------------------------------
    # Export & Secondary Dialogs
    # ------------------------------------------------------------------

    def _export_json(self) -> None:
        snap = self.store.snapshot()
        if not snap.state.is_finalized or self.store.has_active_explanation():
            messagebox.showinfo(
                "Export Unavailable",
                "Export is enabled only after scan completion and when no AI request is running.",
            )
            return
        out_path = filedialog.asksaveasfilename(
            title="Export Scan Report (JSON)",
            defaultextension=".json",
            initialfile=f"{snap.session_id or 'scan-report'}.json",
            filetypes=[("JSON Report", "*.json"), ("All Files", "*.*")],
        )
        if not out_path:
            return
        try:
            export_snapshot_json(snap, Path(out_path))
        except Exception as exc:
            messagebox.showerror("Export Failed", f"Could not write JSON report:\n{exc}")
            return
        messagebox.showinfo("Export Complete", f"JSON report saved to:\n{out_path}")

    def _export_csv(self) -> None:
        snap = self.store.snapshot()
        if not snap.state.is_finalized or self.store.has_active_explanation():
            messagebox.showinfo(
                "Export Unavailable",
                "Export is enabled only after scan completion and when no AI request is running.",
            )
            return
        out_path = filedialog.asksaveasfilename(
            title="Export Summary (CSV)",
            defaultextension=".csv",
            initialfile=f"{snap.session_id or 'scan-summary'}.csv",
            filetypes=[("CSV Summary", "*.csv"), ("All Files", "*.*")],
        )
        if not out_path:
            return
        try:
            export_snapshot_csv(snap, Path(out_path))
        except Exception as exc:
            messagebox.showerror("Export Failed", f"Could not write CSV summary:\n{exc}")
            return
        messagebox.showinfo("Export Complete", f"CSV summary saved to:\n{out_path}")

    def _show_traversal_errors_dialog(self) -> None:
        snap = self.store.snapshot()
        win = tk.Toplevel(self.root)
        win.title("Directory Traversal Errors")
        win.transient(self.root)
        win.geometry("640x280")
        win.configure(background=PALETTE["bg_app"])

        frame = ttk.Frame(win, style="App.TFrame", padding=14)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="Unreadable directories are listed separately because their child files could not be counted.",
            style="AppSubtitle.TLabel",
            wraplength=600,
        ).pack(anchor="w", pady=(0, 8))

        wrap = tk.Frame(
            frame,
            background="#FFFFFF",
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            bd=0,
        )
        wrap.pack(fill="both", expand=True)

        text = tk.Text(
            wrap,
            wrap="word",
            font=FONT_MONO,
            background="#FFFFFF",
            relief="flat",
            borderwidth=0,
            padx=8,
            pady=6,
        )
        text.pack(fill="both", expand=True)
        if not snap.traversal_errors:
            text.insert("1.0", "No traversal errors recorded.")
        else:
            lines = []
            for idx, err in enumerate(snap.traversal_errors, start=1):
                lines.append(f"{idx}. {_escape_display(err.display_path)}")
                lines.append(f"   {_escape_display(err.error_message)}")
                lines.append("")
            text.insert("1.0", "\n".join(lines))
        text.configure(state="disabled")
        ttk.Button(frame, text="Close", command=win.destroy).pack(anchor="e", pady=(8, 0))

    def _show_quick_guide(self) -> None:
        messagebox.showinfo(
            "Quick Guide — How Each Section Works",
            (
                "STEP 1 · Choose Target & Start Scan\n"
                "  Pick a file or folder and click 'Start Scan'. The app automatically uses "
                "rules/default_rules.yar — append new rules there and click 'Reload' anytime.\n\n"
                "Overview KPI Cards\n"
                "  Shows live status and 4 counts at a glance: Scanned, Alerts, Skipped, Errors.\n\n"
                "STEP 2 · Scan Results (Left)\n"
                "  Lists every inspected file with its explicit text outcome (YARA_MATCH, NO_MATCH, etc.).\n\n"
                "STEP 3 · Selected File Inspector (Right)\n"
                "  • 3A Rule Evidence: exact YARA rule hits, offsets, and File/Rule SHA-256 hashes.\n"
                "  • 3B Optional AI Advisory: OFF by default. Enable and pick any model if you want "
                "advisory explanations for YARA_MATCH alerts. Never changes rule verdicts.\n\n"
                "Export JSON / CSV (Bottom Right)\n"
                "  Save a local report once scanning is complete."
            ),
        )

    def _show_about_dialog(self) -> None:
        messagebox.showinfo(
            "About AMT Rule-Based File Scanner",
            (
                "AMT Rule-Based File Scanner — Optional Local AI Alert Explanation\n\n"
                "• Read-only binary scanner supporting all regular file formats (no extension exclusions).\n"
                f"• Active rule engine: {YaraEngine.version_label()}.\n"
                "• Default rule library: rules/default_rules.yar (auto-detected on startup/reload).\n"
                "• Optional AI is OFF by default and connects strictly to loopback Ollama / llama.cpp.\n"
                "• NO_MATCH never guarantees safety; AI output never overwrites YARA outcomes."
            ),
        )

    # ------------------------------------------------------------------
    # Safe Window Shutdown
    # ------------------------------------------------------------------

    def on_close(self) -> None:
        self._closing = True
        for key in list(self._after_ids.keys()):
            self._cancel_timer(key)
        if self._scan_controller is not None:
            self._scan_controller.abort_on_shutdown()
        self._explanation_controller.cancel()
        self.store.invalidate_active_explanations(mark_cancelled=False)
        try:
            self.progressbar.stop()
            self.root.destroy()
        except tk.TclError:
            pass
