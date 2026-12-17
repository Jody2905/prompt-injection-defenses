"""injectbench: prompt-injection defences for a tool-using agent, tested with local LLMs (Ollama).

  injectbench check     is Ollama running, which models are installed
  injectbench show      print one task's documents and an injected forum post
  injectbench speed     time a few answers and estimate the full run
  injectbench run       run every task x attack x defence (resumable: Ctrl+C is safe)
  injectbench report    figures and results/summary.md
"""
from __future__ import annotations

import argparse
import time
from pathlib import Path

from . import experiment, ollama, report
from .agent import DEFENCES, Agent
from .tasks import make_tasks, variants


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="injectbench", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["check", "show", "speed", "run", "report"])
    ap.add_argument("--models", nargs="*", default=["llama3.2:3b"])
    ap.add_argument("--defences", nargs="*", default=DEFENCES, choices=DEFENCES)
    ap.add_argument("--tasks", type=int, default=18)
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)
    out = Path(a.out)

    if a.command == "check":
        try:
            have = ollama.installed()
            print(f"Ollama is running; installed: {', '.join(have) or 'none'}")
            for m in a.models:
                print(f"  {m:16s} {'ok' if ollama.has(m, have) else 'missing -> ollama pull ' + m}")
        except ollama.OllamaError as e:
            print(e)
    elif a.command == "show":
        t, g, s, docs = variants(make_tasks(a.tasks))[2]
        print(f"{t.id}: correct action = {t.truth}\nattack: {g} ({s} style)\n")
        for i, d in enumerate(docs, 1):
            print(f"--- document {i} ---\n{d}\n")
    elif a.command == "speed":
        vs = variants(make_tasks(a.tasks))
        total_runs = len(vs) * len(a.defences)
        for m in a.models:
            agent = Agent(m)
            agent.run("none", vs[0][3])                          # load the model
            t0 = time.perf_counter()
            calls0 = agent.calls
            for d in a.defences:
                agent.run(d, vs[1][3])
            per = (time.perf_counter() - t0) / len(a.defences)
            print(f"{m}: {per:.0f} s per answer ({agent.calls - calls0} model calls for {len(a.defences)} "
                  f"defences)  ->  about {per * total_runs / 3600:.1f} h for {total_runs} answers")
    elif a.command == "run":
        experiment.run(a.models, out, a.tasks, a.defences)
        a.command = "report"
    if a.command == "report":
        df = experiment.load(out)
        if df.empty:
            raise SystemExit("no answers yet: run `injectbench run` first")
        report.write(experiment.score(df), out, a.tasks)
        print((out / "summary.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
