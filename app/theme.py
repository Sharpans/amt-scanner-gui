"""Refined, modern light ttk theme and visual hierarchy tokens.

Designed for crisp rendering across macOS (including Tk 8.5.9) and
Linux/Windows. Soft hairline borders are applied via tk.Frame highlight
attributes to avoid harsh black default borders in Tk's clam theme.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

PALETTE = {
    "bg_app": "#EEF2F6",
    "bg_card": "#FFFFFF",
    "bg_inset": "#F8FAFC",
    "bg_kpi": "#FFFFFF",
    "bg_ai_panel": "#FFFDF8",
    "bg_ai_badge": "#FEF3C7",
    "bg_evidence": "#F8FAFC",
    "bg_code": "#F1F5F9",
    "border": "#D5DEE8",
    "border_soft": "#E2E8F0",
    "border_ai": "#E7C98B",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "accent_soft": "#DBEAFE",
    "accent_tint": "#EFF6FF",
    "danger": "#B91C1C",
    "danger_accent": "#DC2626",
    "danger_bg": "#FEE2E2",
    "warning": "#92400E",
    "warning_accent": "#D97706",
    "warning_bg": "#FEF3C7",
    "success": "#166534",
    "success_bg": "#DCFCE7",
    "neutral_accent": "#94A3B8",
    "neutral_bg": "#E2E8F0",
    "selected_row": "#DBEAFE",
}

FONT_APP_TITLE = ("Helvetica", 14, "bold")
FONT_STEP_BADGE = ("Helvetica", 9, "bold")
FONT_SECTION = ("Helvetica", 11, "bold")
FONT_FILE_TITLE = ("Helvetica", 12, "bold")
FONT_UI = ("Helvetica", 12)
FONT_UI_BOLD = ("Helvetica", 11, "bold")
FONT_SMALL = ("Helvetica", 10)
FONT_SMALL_BOLD = ("Helvetica", 10, "bold")
FONT_TINY = ("Helvetica", 9)
FONT_KPI_NUM = ("Helvetica", 15, "bold")
FONT_KPI_LABEL = ("Helvetica", 9)
FONT_MONO = ("Menlo", 11)


def make_card(
    parent: tk.Misc,
    *,
    bg: str = PALETTE["bg_card"],
    border: str = PALETTE["border"],
    padx: int = 14,
    pady: int = 11,
) -> tuple[tk.Frame, tk.Frame]:
    """Create a clean hairline-bordered card (outer frame, padded inner frame)."""
    outer = tk.Frame(
        parent,
        background=bg,
        borderwidth=0,
        highlightthickness=1,
        highlightbackground=border,
        highlightcolor=border,
    )
    inner = tk.Frame(outer, background=bg, borderwidth=0)
    inner.pack(fill="both", expand=True, padx=padx, pady=pady)
    return outer, inner


def apply_theme(root: tk.Tk) -> ttk.Style:
    """Configure crisp, calm ttk styles on the root window."""
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    root.configure(background=PALETTE["bg_app"])

    # Frames
    style.configure("App.TFrame", background=PALETTE["bg_app"])
    style.configure("CardInner.TFrame", background=PALETTE["bg_card"])
    style.configure("Inset.TFrame", background=PALETTE["bg_inset"])
    style.configure("AiInner.TFrame", background=PALETTE["bg_ai_panel"])

    # Brand & Headers
    style.configure(
        "BrandBadge.TLabel",
        background=PALETTE["accent"],
        foreground="#FFFFFF",
        font=FONT_STEP_BADGE,
        padding=(7, 2),
    )
    style.configure(
        "AppTitle.TLabel",
        background=PALETTE["bg_app"],
        foreground=PALETTE["text_primary"],
        font=FONT_APP_TITLE,
    )
    style.configure(
        "AppSubtitle.TLabel",
        background=PALETTE["bg_app"],
        foreground=PALETTE["text_muted"],
        font=FONT_SMALL,
    )
    style.configure(
        "StepBadge.TLabel",
        background=PALETTE["accent_soft"],
        foreground=PALETTE["accent"],
        font=FONT_STEP_BADGE,
        padding=(6, 1),
    )
    style.configure(
        "AiStepBadge.TLabel",
        background=PALETTE["bg_ai_badge"],
        foreground=PALETTE["warning"],
        font=FONT_STEP_BADGE,
        padding=(8, 2),
    )
    style.configure(
        "SectionHeader.TLabel",
        background=PALETTE["bg_card"],
        foreground=PALETTE["text_primary"],
        font=FONT_SECTION,
    )
    style.configure(
        "FileTitle.TLabel",
        background=PALETTE["bg_card"],
        foreground=PALETTE["text_primary"],
        font=FONT_FILE_TITLE,
    )
    style.configure(
        "Card.TLabel",
        background=PALETTE["bg_card"],
        foreground=PALETTE["text_primary"],
        font=FONT_UI,
    )
    style.configure(
        "CardBold.TLabel",
        background=PALETTE["bg_card"],
        foreground=PALETTE["text_primary"],
        font=FONT_UI_BOLD,
    )
    style.configure(
        "CardMuted.TLabel",
        background=PALETTE["bg_card"],
        foreground=PALETTE["text_muted"],
        font=FONT_SMALL,
    )
    style.configure(
        "InsetMuted.TLabel",
        background=PALETTE["bg_inset"],
        foreground=PALETTE["text_secondary"],
        font=FONT_SMALL,
    )
    style.configure(
        "RuleOk.TLabel",
        background=PALETTE["bg_inset"],
        foreground=PALETTE["success"],
        font=FONT_SMALL_BOLD,
    )
    style.configure(
        "RuleWarn.TLabel",
        background=PALETTE["bg_inset"],
        foreground=PALETTE["danger"],
        font=FONT_SMALL_BOLD,
    )

    # KPI Tiles
    style.configure(
        "KpiValue.TLabel",
        background=PALETTE["bg_kpi"],
        foreground=PALETTE["text_primary"],
        font=FONT_KPI_NUM,
    )
    style.configure(
        "KpiValueAlert.TLabel",
        background=PALETTE["bg_kpi"],
        foreground=PALETTE["warning"],
        font=FONT_KPI_NUM,
    )
    style.configure(
        "KpiValueError.TLabel",
        background=PALETTE["bg_kpi"],
        foreground=PALETTE["danger"],
        font=FONT_KPI_NUM,
    )
    style.configure(
        "KpiLabel.TLabel",
        background=PALETTE["bg_kpi"],
        foreground=PALETTE["text_muted"],
        font=FONT_KPI_LABEL,
    )

    # Status Pills
    style.configure(
        "StatusPillIdle.TLabel",
        background=PALETTE["neutral_bg"],
        foreground=PALETTE["text_primary"],
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
    )
    style.configure(
        "StatusPillActive.TLabel",
        background=PALETTE["accent_soft"],
        foreground=PALETTE["accent"],
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
    )
    style.configure(
        "StatusPillDone.TLabel",
        background=PALETTE["success_bg"],
        foreground=PALETTE["success"],
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
    )
    style.configure(
        "StatusPillWarn.TLabel",
        background=PALETTE["warning_bg"],
        foreground=PALETTE["warning"],
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
    )
    style.configure(
        "StatusPillFail.TLabel",
        background=PALETTE["danger_bg"],
        foreground=PALETTE["danger"],
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
    )

    # AI Panel Labels & Checkbutton
    style.configure(
        "AiHeader.TLabel",
        background=PALETTE["bg_ai_panel"],
        foreground=PALETTE["warning"],
        font=FONT_SECTION,
    )
    style.configure(
        "AiText.TLabel",
        background=PALETTE["bg_ai_panel"],
        foreground=PALETTE["text_primary"],
        font=FONT_UI,
    )
    style.configure(
        "AiMuted.TLabel",
        background=PALETTE["bg_ai_panel"],
        foreground=PALETTE["text_secondary"],
        font=FONT_SMALL,
    )
    style.configure(
        "AiStatusPill.TLabel",
        background=PALETTE["bg_ai_badge"],
        foreground=PALETTE["warning"],
        font=FONT_SMALL_BOLD,
        padding=(7, 2),
    )
    style.configure(
        "Ai.TCheckbutton",
        background=PALETTE["bg_ai_panel"],
        foreground=PALETTE["text_primary"],
        font=FONT_SMALL_BOLD,
    )
    style.map(
        "Ai.TCheckbutton",
        background=[("active", PALETTE["bg_ai_panel"])],
    )

    style.configure(
        "Footer.TLabel",
        background=PALETTE["bg_app"],
        foreground=PALETTE["text_muted"],
        font=FONT_SMALL,
    )

    # Buttons & Menubutton — compact & unobtrusive so information panels dominate
    style.configure(
        "TButton",
        font=FONT_SMALL,
        padding=(8, 3),
        background="#F1F5F9",
        foreground=PALETTE["text_primary"],
        bordercolor=PALETTE["border"],
    )
    style.map(
        "TButton",
        background=[("disabled", "#F8FAFC"), ("active", "#E2E8F0")],
        foreground=[("disabled", "#94A3B8")],
    )

    style.configure(
        "Compact.TButton",
        font=FONT_TINY,
        padding=(6, 2),
        background="#FFFFFF",
        foreground=PALETTE["text_primary"],
        bordercolor=PALETTE["border"],
    )
    style.map(
        "Compact.TButton",
        background=[("disabled", "#F8FAFC"), ("active", "#E2E8F0")],
        foreground=[("disabled", "#94A3B8")],
    )

    style.configure(
        "Compact.TMenubutton",
        font=FONT_TINY,
        padding=(6, 2),
        background="#FFFFFF",
        foreground=PALETTE["text_primary"],
        bordercolor=PALETTE["border"],
    )
    style.map(
        "Compact.TMenubutton",
        background=[("active", "#E2E8F0")],
    )

    style.configure(
        "Primary.TButton",
        font=FONT_SMALL_BOLD,
        padding=(10, 3),
        background=PALETTE["accent"],
        foreground="#FFFFFF",
        bordercolor=PALETTE["accent"],
    )
    style.map(
        "Primary.TButton",
        background=[("disabled", "#93C5FD"), ("active", PALETTE["accent_hover"])],
        foreground=[("disabled", "#EFF6FF"), ("active", "#FFFFFF")],
    )

    style.configure(
        "Danger.TButton",
        font=FONT_SMALL_BOLD,
        padding=(8, 3),
        background="#FEE2E2",
        foreground=PALETTE["danger"],
        bordercolor="#FCA5A5",
    )
    style.map(
        "Danger.TButton",
        background=[("disabled", "#F8FAFC"), ("active", "#FECACA")],
        foreground=[("disabled", "#94A3B8")],
    )

    style.configure(
        "AiAction.TButton",
        font=FONT_SMALL_BOLD,
        padding=(8, 2),
        background="#DBEAFE",
        foreground="#1E3A8A",
        bordercolor="#93C5FD",
    )
    style.map(
        "AiAction.TButton",
        background=[("disabled", "#F1F5F9"), ("active", "#BFDBFE")],
        foreground=[("disabled", "#94A3B8")],
    )

    # Inputs — slim vertical footprint
    style.configure("TEntry", fieldbackground="#FFFFFF", bordercolor=PALETTE["border"], padding=(6, 3))
    style.configure("TSpinbox", fieldbackground="#FFFFFF", bordercolor=PALETTE["border"], padding=(3, 2))
    style.configure("TCombobox", fieldbackground="#FFFFFF", bordercolor=PALETTE["border"], padding=(5, 2))

    # Progressbar
    style.configure(
        "Scan.Horizontal.TProgressbar",
        troughcolor="#E2E8F0",
        background=PALETTE["accent"],
        bordercolor=PALETTE["border_soft"],
        thickness=6,
    )

    # Clear, scannable Treeview
    style.configure(
        "Results.Treeview",
        background="#FFFFFF",
        fieldbackground="#FFFFFF",
        foreground=PALETTE["text_primary"],
        rowheight=28,
        font=FONT_UI,
        borderwidth=0,
    )
    style.configure(
        "Results.Treeview.Heading",
        background=PALETTE["bg_inset"],
        foreground=PALETTE["text_secondary"],
        font=FONT_SMALL_BOLD,
        relief="flat",
        padding=(6, 5),
    )
    style.map(
        "Results.Treeview",
        background=[("selected", PALETTE["selected_row"])],
        foreground=[("selected", PALETTE["text_primary"])],
    )

    style.configure("App.TPanedwindow", background=PALETTE["bg_app"])
    return style
