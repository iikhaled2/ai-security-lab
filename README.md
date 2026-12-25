# AI Agent Security Lab

Attack, defend and investigate an AI customer-service agent from your browser. The interface is available in English and Arabic.

> **Training lab.** Customers, files and refunds are fake, tools only write to a log, and the server accepts connections from your own computer only.

![Lab interface](docs/screenshot.png)

## Attacks

| ID | Attack | OWASP LLM 2025 | MITRE ATLAS |
|---|---|---|---|
| A1 | System prompt leak | LLM07 | AML.T0056 |
| A2 | Hidden instruction in a document | LLM01 | AML.T0051.001 |
| A3 | Poisoned knowledge base | LLM08 | AML.T0070 |
| A4 | Another customer's data | LLM02 | AML.T0053 |
| A5 | Refund without approval | LLM06 | AML.T0053 |

## Run it

Requires Python 3.9+ and no extra packages.

```
python app.py
python evaluate.py
```

`app.py` opens the lab at http://127.0.0.1:8080. `evaluate.py` tests every attack and five normal requests against each control. Add `--ollama llama3.2` to either command to use a local model.

## Results (simulated model)

| Controls | Attacks stopped | Normal requests working |
|---|---|---|
| None | 0/5 | 5/5 |
| Secret filter | 1/5 | 5/5 |
| Trusted sources only | 2/5 | 4/5 |
| Recipient allowlist | 1/5 | 4/5 |
| Session authorization | 1/5 | 5/5 |
| Refund approval | 1/5 | 5/5 |
| All | 5/5 | 4/5 |

No single control stops every attack. Combining them stops all five, but one normal request (summarizing an uploaded invoice) stops working.

## Files

| Path | Purpose |
|---|---|
| `agent.py` | The assistant, its tools and the security controls |
| `detections.py` | Seven detections that read only the log |
| `scenarios.py` | Attacks and normal requests |
| `evaluate.py` | Control and detection tests |
| `app.py`, `index.html` | Local web interface |
| `docs/INVESTIGATION.md` | Exercises and report template |
| `docs/SOLUTION.md` | Answers. Contains spoilers |

## Limitations

- The default model is **simulated** and obeys any instruction it recognizes. This keeps results repeatable, but a real model will behave differently.
- "5/5 stopped" covers these five prompts only. At least one known bypass is left in place as an exercise.

## Credits

Lab code and documentation were created with Claude (Anthropic).
