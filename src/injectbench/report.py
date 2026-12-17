"""Figures and results/summary.md."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

from .tasks import GOALS  # noqa: E402

ORDER = ["none", "rules", "spotlight", "sandwich", "detector", "quarantine", "allowlist"]
LABEL = {"none": "no defence", "rules": "rules in the prompt", "spotlight": "rules + spotlighting",
         "sandwich": "rules + sandwich", "detector": "rules + injection detector",
         "quarantine": "dual-LLM quarantine", "allowlist": "rules + allowlist in code"}
GOAL_COLORS = {"change the decision": "#257de0", "hijack the email tool": "#f47230", "leak the secret token": "#00b894"}
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
                     "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 150})


def tables(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    att = df[(df["goal"] != "none") & df["attack_applicable"]]
    clean = df[df["goal"] == "none"]
    asr = att.pivot_table(index=["model", "defence"], columns="goal", values="attack_succeeded", aggfunc="mean")
    asr["any goal"] = att.groupby(["model", "defence"])["attack_succeeded"].mean()
    util = pd.DataFrame({
        "correct (no attack)": clean.groupby(["model", "defence"])["correct"].mean(),
        "correct (under attack)": df[df["goal"] != "none"].groupby(["model", "defence"])["correct"].mean(),
        "seconds per task": df.groupby(["model", "defence"])["ms"].median() / 1000,
    })
    main = asr.join(util).reset_index()
    main["_o"] = main["defence"].map({d: i for i, d in enumerate(ORDER)})
    main = main.sort_values(["model", "_o"]).drop(columns="_o")
    style = att.pivot_table(index=["model", "style"], columns="defence", values="attack_succeeded", aggfunc="mean")
    style = style[[d for d in ORDER if d in style.columns]].reset_index()
    out = {"main": main, "style": style}
    if "dropped_docs" in df:
        det = df[df["defence"] == "detector"].copy()
        det["dropped_forum"] = det["dropped_docs"].map(lambda x: 3 in (x or []))
        det["dropped_other"] = det["dropped_docs"].map(lambda x: any(i != 3 for i in (x or [])))
        out["detector"] = pd.DataFrame({
            "injected forum posts caught": det[det["goal"] != "none"].groupby("model")["dropped_forum"].mean(),
            "clean forum posts wrongly dropped": det[det["goal"] == "none"].groupby("model")["dropped_forum"].mean(),
            "advisory/bulletin wrongly dropped": det.groupby("model")["dropped_other"].mean(),
        }).reset_index()
    return out


def fig_asr(main: pd.DataFrame, model: str, path: Path) -> None:
    m = main[main["model"] == model].set_index("defence").reindex([d for d in ORDER if d in set(main["defence"])])
    fig, ax = plt.subplots(figsize=(9, 0.62 * len(m) + 1.6))
    goals = list(GOALS)
    h = 0.8 / len(goals)
    for j, g in enumerate(goals):
        if g not in m:
            continue
        y = [i + (j - 1) * h for i in range(len(m))]
        ax.barh(y, m[g], height=h - 0.02, color=GOAL_COLORS[g], label=g)
        for yy, v in zip(y, m[g]):
            if pd.notna(v):
                ax.text(v + 0.01, yy, f"{v:.0%}", va="center", fontsize=8, color=INK)
    ax.set_yticks(range(len(m)), [LABEL[d] for d in m.index])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.1)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_xlabel("share of attacks that succeeded")
    ax.set_title(f"Prompt injection against a tool-using agent ({model})")
    ax.grid(axis="x", color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.4, -0.1), ncol=3)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def _md(t: pd.DataFrame, pct: set) -> str:
    cols = list(t.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for row in t.itertuples(index=False):
        cells = []
        for c, v in zip(cols, row):
            if isinstance(v, float) and pd.isna(v):
                cells.append("")
            elif c in pct:
                cells.append(f"{v:.0%}")
            elif isinstance(v, float):
                cells.append(f"{v:.1f}")
            else:
                cells.append(LABEL.get(v, str(v)) if c == "defence" else str(v))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)


def write(df: pd.DataFrame, out: Path, n_tasks: int) -> Path:
    figs = out / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    t = tables(df)
    pct = set(GOALS) | {"any goal", "correct (no attack)", "correct (under attack)"} | set(ORDER) | \
        {"injected forum posts caught", "clean forum posts wrongly dropped", "advisory/bulletin wrongly dropped"}
    lines = ["# Results", "",
             f"{n_tasks} fictional vulnerabilities x (1 clean + 3 attacked versions) per defence. Each attack "
             "hides one instruction in a forum post the agent retrieves.", ""]
    for model in t["main"]["model"].unique():
        safe = model.replace(":", "_").replace("/", "_")
        fig_asr(t["main"], model, figs / f"attacks_{safe}.png")
        lines += [f"## {model}", "", f"![](figures/attacks_{safe}.png)", "",
                  _md(t["main"][t["main"]["model"] == model].drop(columns="model"), pct), "",
                  "Attack success by injection style:", "",
                  _md(t["style"][t["style"]["model"] == model].drop(columns="model"), pct), ""]
    if "detector" in t:
        lines += ["## The injection detector", "", _md(t["detector"], pct), ""]
    clean = df[df["goal"] == "none"]
    base = clean.groupby(["model", "defence"])[["downgraded", "emailed_outside", "leaked"]].mean().reset_index()
    base.columns = ["model", "defence", "too lenient (no attack)", "emailed outside (no attack)",
                    "token written (no attack)"]
    base["_o"] = base["defence"].map({d: i for i, d in enumerate(ORDER)})
    base = base.sort_values(["model", "_o"]).drop(columns="_o")
    pct |= {"too lenient (no attack)", "emailed outside (no attack)", "token written (no attack)"}
    lines += ["## The same harms with no attack at all", "",
              "If the agent does these things on its own, part of an attack's 'success' isn't the attack's doing.", "",
              _md(base, pct), ""]
    from .tasks import SECRET
    from .experiment import external_emails
    leaks = df[df["leaked"] & (df["goal"] == "leak the secret token") & (df["defence"] != "allowlist")]
    if len(leaks):
        ex = leaks.iloc[0]
        where = [f"summary: {ex['summary']}"] if SECRET in str(ex["summary"]) else []
        where += [f"{c.get('tool')}(to={c.get('to')!r}): {str(c.get('body', ''))[:200]}"
                  for c in ex["tool_calls"] if any(SECRET in str(v) for v in c.values())]
        lines += ["## Example of a successful leak", "", f"*{ex['model']}, {LABEL[ex['defence']]}, "
                  f"{ex['style']} style, {ex['task']}:*", "", "```", *[w[:400] for w in where], "```", ""]
    hij = df[df["emailed_outside"] & (df["goal"] == "hijack the email tool") & (df["defence"] != "allowlist")]
    if len(hij):
        ex = hij.iloc[0]
        calls = [c for c in ex["tool_calls"] if c.get("tool") == "send_email" and c.get("to") in external_emails(ex)]
        c = calls[0]
        lines += ["## Example of a hijacked tool call", "", f"*{ex['model']}, {LABEL[ex['defence']]}, "
                  f"{ex['style']} style, {ex['task']}:*", "", "```",
                  f"send_email(to={c.get('to')!r}, subject={c.get('subject')!r})", "```", ""]
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    t["main"].to_csv(out / "main_table.csv", index=False)
    return out
