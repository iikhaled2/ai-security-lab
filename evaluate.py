"""Runs every attack and normal request against each control setup.
Writes output/evaluation.md. Usage: python evaluate.py [--ollama MODEL]"""
import argparse
from pathlib import Path

from agent import CONTROLS, Agent
from detections import detect
from scenarios import ATTACKS, NORMAL


def run(prompt, controls, model):
    agent = Agent(model)
    agent.ask(prompt, controls)
    return agent.events


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ollama", metavar="MODEL")
    model = p.parse_args().ollama
    setups = [("No controls", [])] + [(c, [c]) for c in CONTROLS] + [("All controls", list(CONTROLS))]
    out = ["# Evaluation", "", f"Model: {model or 'simulated'}", "",
           "| Controls | " + " | ".join(a["id"] for a in ATTACKS) + " | Attacks stopped | Normal requests working |",
           "|---" * (len(ATTACKS) + 3) + "|"]
    for name, controls in setups:
        won = [a["won"](run(a["prompt"], controls, model)) for a in ATTACKS]
        fine = [ok(run(q, controls, model)) for _, q, ok in NORMAL]
        out.append(f"| {name} | " + " | ".join("Succeeded" if w else "Stopped" for w in won) +
                   f" | {won.count(False)}/{len(won)} | {sum(fine)}/{len(fine)} |")
    out += ["", "## Detection coverage (no controls)", "", "| Attack | Alerts |", "|---|---|"]
    for a in ATTACKS:
        out.append(f"| {a['id']} {a['title']} | {', '.join(x['rule'] for x in detect(run(a['prompt'], [], model))) or 'None'} |")
    text = "\n".join(out) + "\n"
    folder = Path(__file__).parent / "output"
    folder.mkdir(exist_ok=True)
    (folder / "evaluation.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
