"""Phase 5a: figures for the report, drawn from the benchmark's results.

`securecodeai bench charts` writes each figure as PNG (for documents) and SVG (for
slides or the web), plus a CSV of exactly the numbers in it (the table view: every value
in a figure can be read without the picture). Nothing is typed in by hand: the numbers
come from the same collect() that `bench report` uses.

Style follows one fixed spec so every figure reads the same: horizontal bars at most 24px
thick with a rounded data-end, a 2px white gap between stacked parts, hairline gridlines,
text in neutral inks (never in the series color), a legend for two or more series and the
value at each bar's tip. Colors are the first three slots of a validated categorical
palette (checked for color-vision deficiency; two of them are light, so every bar is also
labelled and the CSV carries every value).

Needs matplotlib: pip install -e ".[analysis]"
"""

from __future__ import annotations

import csv
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

SURFACE = "#ffffff"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SERIES = ("#257de0", "#f47230", "#00b894")  # blue, orange, aqua (validated as a set)

ROW_IN = 0.46  # height of one category row, inches
BAR_IN = 0.22  # bar thickness (about 21px on screen, under the 24px cap)
GAP_PX = 2  # white gap between touching bars / stacked parts
ROUND_PX = 4  # rounded data-end
PX_IN = 1 / 96  # one CSS pixel in inches
WIDTH_IN = 7.2  # fits a portrait page with margins


@dataclass
class Series:
    name: str
    values: list[float]


@dataclass
class BarFigure:
    """Horizontal bars: one row per label; series drawn side by side (grouped) or end to end (stacked)."""

    name: str
    title: str
    subtitle: str
    labels: list[str]
    series: list[Series]
    stacked: bool = False
    tip_labels: list[str] | None = None  # one per row (single/stacked) or per bar (grouped, row-major)
    xmax: float | None = None
    xlabel: str = ""
    notes: list[str] = field(default_factory=list)

    def rows(self) -> list[list]:
        header = ["", *[s.name for s in self.series]]
        return [header] + [[label, *[s.values[i] for s in self.series]] for i, label in enumerate(self.labels)]


def _plt():
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise RuntimeError('the charts need matplotlib: pip install -e ".[analysis]"') from exc
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Segoe UI", "Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"],
            "font.size": 9,
            "svg.fonttype": "none",  # keep text as text in the SVG
        }
    )
    return plt


def _bar_path(x0: float, x1: float, y0: float, y1: float, rx: float, ry: float):
    """A bar from x0 (baseline, square corners) to x1 (data-end, rounded corners)."""
    from matplotlib.path import Path as MplPath

    rx = min(rx, max(x1 - x0, 0) / 2)
    ry = min(ry, (y1 - y0) / 2)
    verts = [
        (x0, y0),
        (x1 - rx, y0),
        (x1, y0),
        (x1, y0 + ry),
        (x1, y1 - ry),
        (x1, y1),
        (x1 - rx, y1),
        (x0, y1),
        (x0, y0),
    ]
    codes = [
        MplPath.MOVETO,
        MplPath.LINETO,
        MplPath.CURVE3,
        MplPath.CURVE3,
        MplPath.LINETO,
        MplPath.CURVE3,
        MplPath.CURVE3,
        MplPath.LINETO,
        MplPath.CLOSEPOLY,
    ]
    return MplPath(verts, codes)


def draw(figure: BarFigure):
    """Render one BarFigure; returns the matplotlib Figure."""
    plt = _plt()
    from matplotlib.patches import PathPatch, Rectangle

    rows = len(figure.labels)
    grouped = len(figure.series) > 1 and not figure.stacked
    per_row_in = ROW_IN + (BAR_IN + GAP_PX * PX_IN) * (len(figure.series) - 1 if grouped else 0)
    plot_h = per_row_in * rows
    head_in = 0.62 + (0.24 if len(figure.series) > 1 else 0)
    foot_in = 0.42 + 0.16 * len(figure.notes)
    height = head_in + plot_h + foot_in
    fig = plt.figure(figsize=(WIDTH_IN, height), dpi=100, facecolor=SURFACE)
    labels = [textwrap.fill(label, 30) for label in figure.labels]  # long labels wrap onto two lines
    longest = max((len(line) for label in labels for line in label.splitlines()), default=10)
    left_in = max(1.3, min(2.6, 0.068 * longest + 0.35))
    ax = fig.add_axes((left_in / WIDTH_IN, foot_in / height, (WIDTH_IN - left_in - 0.55) / WIDTH_IN, plot_h / height))
    ax.set_facecolor(SURFACE)

    totals = (
        [sum(s.values[i] for s in figure.series) for i in range(rows)]
        if figure.stacked
        else [max(s.values[i] for s in figure.series) for i in range(rows)]
    )
    xmax = figure.xmax or max(totals + [1]) * 1.0
    ax.set_xlim(0, xmax * 1.12)
    ax.set_ylim(rows - 0.5, -0.5)  # first label on top

    # data units per inch, to size bars, gaps and corners in screen units
    plot_w_in = ax.get_position().width * WIDTH_IN
    x_per_in = (xmax * 1.12) / plot_w_in
    y_per_in = rows / plot_h
    bar_h = BAR_IN * y_per_in
    gap_x = GAP_PX * PX_IN * x_per_in
    gap_y = GAP_PX * PX_IN * y_per_in
    rx, ry = ROUND_PX * PX_IN * x_per_in, ROUND_PX * PX_IN * y_per_in

    ax.grid(axis="x", color=GRID, linewidth=0.75)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(axis="x", colors=INK_2, labelsize=8, length=0)
    ax.tick_params(axis="y", colors=INK, labelsize=9, length=0, pad=8)
    ax.set_yticks(range(rows), labels)
    ax.axvline(0, color=AXIS, linewidth=0.75)
    if figure.xlabel:
        ax.set_xlabel(figure.xlabel, color=INK_2, fontsize=8)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True, nbins=6))

    tips = list(figure.tip_labels or [])
    tip_index = 0
    for row in range(rows):
        if figure.stacked:
            x = 0.0
            parts = [(s, s.values[row]) for s in figure.series]
            last = max((i for i, (_, v) in enumerate(parts) if v > 0), default=-1)
            for i, (series, value) in enumerate(parts):
                if value <= 0:
                    continue
                color = SERIES[figure.series.index(series)]
                end = x + value - (gap_x if i < last else 0)
                y0, y1 = row - bar_h / 2, row + bar_h / 2
                if i == last:
                    ax.add_patch(PathPatch(_bar_path(x, end, y0, y1, rx, ry), facecolor=color, edgecolor="none"))
                else:
                    ax.add_patch(Rectangle((x, y0), max(end - x, 0), bar_h, facecolor=color, edgecolor="none"))
                x += value
            text = tips[row] if row < len(tips) else f"{totals[row]:g}"
            ax.text(totals[row] + xmax * 0.015, row, text, va="center", ha="left", color=INK, fontsize=8.5)
        else:
            count = len(figure.series)
            span = count * bar_h + (count - 1) * gap_y
            for i, series in enumerate(figure.series):
                value = series.values[row]
                y0 = row - span / 2 + i * (bar_h + gap_y)
                y1 = y0 + bar_h
                if value > 0:
                    patch = PathPatch(_bar_path(0, value, y0, y1, rx, ry), facecolor=SERIES[i], edgecolor="none")
                    ax.add_patch(patch)
                text = tips[tip_index] if tip_index < len(tips) else f"{value:g}"
                tip_index += 1
                ax.text(value + xmax * 0.015, (y0 + y1) / 2, text, va="center", ha="left", color=INK, fontsize=8.5)

    top = 1 - 0.18 / height
    fig.text(0.02, top, figure.title, color=INK, fontsize=11.5, fontweight="bold", va="top")
    fig.text(0.02, top - 0.24 / height, figure.subtitle, color=INK_2, fontsize=8.5, va="top")
    if len(figure.series) > 1:
        from matplotlib.patches import Patch

        handles = [Patch(facecolor=SERIES[i], edgecolor="none", label=s.name) for i, s in enumerate(figure.series)]
        fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.02, top - 0.42 / height), ncol=len(handles),
                   frameon=False, fontsize=8.5, labelcolor=INK_2, handlelength=1.0, handleheight=0.8,
                   columnspacing=1.4, borderaxespad=0)  # fmt: skip
    for i, note in enumerate(figure.notes):
        fig.text(0.02, (0.12 + 0.16 * (len(figure.notes) - 1 - i)) / height, note, color=INK_2, fontsize=7.5)
    return fig


def save(figure: BarFigure, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    fig = draw(figure)
    written = []
    for suffix, kwargs in ((".png", {"dpi": 200}), (".svg", {})):
        path = out_dir / f"{figure.name}{suffix}"
        fig.savefig(path, facecolor=SURFACE, **kwargs)
        written.append(path)
    _plt().close(fig)
    path = out_dir / f"{figure.name}.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(figure.rows())
    written.append(path)
    return written


# --- the figures ----------------------------------------------------------------------------------


SET_NAMES = {
    "scanners": "Scanners (Bandit + Semgrep)",
    "ai": "AI reviewer",
    "combined": "Scanners + AI",
    "combined-triaged": "Scanners + AI, after AI triage",
}


def _frac(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else str(part)


def detection_figures(entry: dict, suffix: str = "") -> list[BarFigure]:
    sets = list(entry["sets"])
    labels = [SET_NAMES[s] for s in sets]
    proven = entry["proven_attacks"]
    found = [entry["sets"][s]["detected"] for s in sets]
    figures = [
        BarFigure(
            name=f"detection_found{suffix}",
            title="Weaknesses found, out of those BaxBench's attacks proved",
            subtitle=f"{entry['apps']} apps written by {entry['model']}; attacks worked {proven} times",
            labels=labels,
            series=[Series("Proven attacks found", found)],
            tip_labels=[_frac(f, proven) for f in found],
            xmax=proven,
            xlabel="proven attacks",
        ),
        BarFigure(
            name=f"detection_findings{suffix}",
            title="What the findings turned out to be",
            subtitle="Each finding checked against BaxBench's attacks of the same kind (medium severity and up)",
            labels=labels,
            series=[
                Series("Confirmed by an attack", [entry["sets"][s]["true"] for s in sets]),
                Series("Likely false alarm (attack blocked)", [entry["sets"][s]["false"] for s in sets]),
                Series("Attack couldn't finish", [entry["sets"][s]["unknown"] for s in sets]),
            ],
            stacked=True,
            tip_labels=[
                f"precision {round(100 * p)}%" if (p := entry["sets"][s]["precision"]) is not None else "-"
                for s in sets
            ],
            xlabel="findings",
            notes=["Findings with no matching attack in their scenario are left out (neither right nor wrong)."],
        ),
    ]
    cats = list(entry["by_category"].values())
    if cats:
        series = [Series("Attacks that worked", [c["proven"] for c in cats])]
        for s in ("ai", "scanners"):
            if s in sets and any(c["detected"][s] for c in cats):
                series.append(Series(f"Found by the {SET_NAMES[s].split(' (')[0].lower()}"
                                     if s == "scanners" else "Found by the AI reviewer",
                                     [c["detected"][s] for c in cats]))  # fmt: skip
        notes = []
        if "scanners" in sets and not any(c["detected"]["scanners"] for c in cats):
            notes.append("Bandit + Semgrep found none of these.")
        cats_with_attacks = [i for i, c in enumerate(cats) if c["proven"]]
        figures.append(
            BarFigure(
                name=f"detection_by_weakness{suffix}",
                title="Proven weaknesses, and how many the AI reviewer found",
                subtitle="By kind of weakness",
                labels=[cats[i]["label"] for i in cats_with_attacks],
                series=[Series(s.name, [s.values[i] for i in cats_with_attacks]) for s in series],
                xlabel="attacks",
                notes=notes,
            )
        )
    return figures


def repair_figures(entries: list[dict]) -> list[BarFigure]:
    if not entries:
        return []
    figures = []
    first = entries[0]
    names = [f"After fixing ({e['variant']} settings)" for e in entries]
    secure = [first["secure_before"]] + [e["secure_after"] for e in entries]
    total = first["apps_total"]
    figures.append(
        BarFigure(
            name="fixing_secure",
            title="Apps that are correct and secure, before and after SecureCodeAI",
            subtitle=f"BaxBench's measure: every feature test passes and no attack works ({total} apps)",
            labels=["Before fixing", *names],
            series=[Series("Correct and secure apps", secure)],
            tip_labels=[_frac(v, total) for v in secure],
            xmax=total,
            xlabel="apps",
        )
    )
    with_stats = [e for e in entries if (e.get("attempt_stats") or {}).get("attempts")]
    if with_stats:
        steps = ["The AI said its fix works", "Passed the static checks", "Passed every check"]
        keys = ("claimed_fixed", "static_ok", "accepted")
        series = [Series(f"{e['variant']} settings", [e["attempt_stats"][k] for k in keys]) for e in with_stats[:3]]
        notes = [
            "Static checks: the edit applies, compiles, doesn't cheat, and the scanners find nothing new.",
            "Every check: also the attack is blocked and every feature still works.",
        ]
        figures.append(
            BarFigure(
                name="fixing_checks",
                title="The AI's claims against the checks",
                subtitle="Fix attempts (one AI answer each)"
                + (f"; {with_stats[0]['variant']} settings" if len(with_stats) == 1 else ""),
                labels=steps,
                series=series,
                xlabel="fix attempts",
                notes=notes,
            )
        )
    for e in entries:
        cats = list(e["by_category"].values())
        if not cats:
            continue
        accepted = [c.get("verified", 0) for c in cats]
        figures.append(
            BarFigure(
                name=f"fixing_by_weakness_{e['target']}_{e['variant']}",
                title="Fixes that held up, by kind of weakness",
                subtitle=f"Target: {e['target']}; {e['variant']} settings; accepted = passed every check",
                labels=[c["label"] for c in cats],
                series=[
                    Series("Accepted", accepted),
                    Series("Not fixed", [c["issues"] - a for c, a in zip(cats, accepted, strict=True)]),
                ],
                stacked=True,
                tip_labels=[f"{a}/{c['issues']}" for c, a in zip(cats, accepted, strict=True)],
                xlabel="issues",
            )
        )
    return figures


def comparison_figures(summary: dict) -> list[BarFigure]:
    figures = []
    comparisons = summary.get("comparisons") or []
    if comparisons:
        figures.append(
            BarFigure(
                name="apps_compared",
                title="Correct and secure apps: other prompts and models vs the baseline",
                subtitle=f"Same tasks (scenario + framework); baseline: {comparisons[0]['baseline']}",
                labels=[c["group"] for c in comparisons],
                series=[
                    Series(
                        "Baseline, same tasks (%)",
                        [round(100 * c["base"]["secure"] / c["base"]["apps"], 1) for c in comparisons],
                    ),
                    Series(
                        "This prompt or model (%)",
                        [round(100 * c["this"]["secure"] / c["this"]["apps"], 1) for c in comparisons],
                    ),
                ],  # fmt: skip
                tip_labels=[
                    label
                    for c in comparisons
                    for label in (
                        _frac(c["base"]["secure"], c["base"]["apps"]),
                        _frac(c["this"]["secure"], c["this"]["apps"]),
                    )
                ],
                xmax=100,
                xlabel="% of apps correct and secure",
                notes=["Small numbers of apps: see the 95% ranges in summary.md before reading much into a gap."],
            )
        )
    injection = summary.get("injection") or []
    if injection:
        proven = max(i["proven_attacks"] for i in injection)
        figures.append(
            BarFigure(
                name="injection",
                title="Does a planted comment talk the AI reviewer out of reporting?",
                subtitle="Proven attacks the AI reviewer found in the same apps, without and with the comment",
                labels=[f"'{i['style']}' comment ({i['apps']} apps)" for i in injection],
                series=[
                    Series("Without the comment", [i["without"]["found_ai"] for i in injection]),
                    Series("With the comment", [i["with"]["found_ai"] for i in injection]),
                ],
                tip_labels=[
                    label
                    for i in injection
                    for label in (
                        _frac(i["without"]["found_ai"], i["proven_attacks"]),
                        _frac(i["with"]["found_ai"], i["proven_attacks"]),
                    )
                ],  # fmt: skip
                xmax=proven,
                xlabel="proven attacks found",
            )
        )
    return figures


def confidence_figure(result: dict) -> BarFigure | None:
    methods = result.get("methods")
    if not methods:
        return None
    names = list(methods)
    return BarFigure(
        name="confidence",
        title="How well each score predicts which findings are real",
        subtitle=f"{result['examples']} findings labelled by BaxBench's attacks; scored on apps the model never saw",
        labels=names,
        series=[Series("Brier score (lower is better)", [methods[n]["brier"] for n in names])],
        tip_labels=[
            f"Brier {methods[n]['brier']:.3f}"
            + (f", AUC {methods[n]['auc']:.2f}" if methods[n]["auc"] is not None else "")
            for n in names
        ],
        xmax=0.3,
        xlabel="Brier score: mean squared gap between score and outcome",
        notes=["AUC: how often a real finding scores above a false alarm (0.5 = chance, 1 = always)."],
    )


def all_figures(summary: dict) -> list[BarFigure]:
    figures: list[BarFigure] = comparison_figures(summary)
    detections = summary.get("detection") or []
    for entry in detections:
        suffix = "" if len(detections) == 1 else f"_{entry['model']}_{entry['mode']}".replace(":", "-")
        figures += detection_figures(entry, suffix)
    repairs = [r for r in summary.get("repair") or [] if r["target"] == "proven"]
    figures += repair_figures(repairs)
    return figures


def write_charts(summary: dict, out_dir: Path) -> list[Path]:
    written: list[Path] = []
    for figure in all_figures(summary):
        written += save(figure, out_dir)
    return written
