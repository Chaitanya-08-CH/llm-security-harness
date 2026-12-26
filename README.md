# LLM Security Testing Harness

An AI help desk assistant for a made-up company, and a suite of 48 attacks that try to make it leak secrets, hand out access or repeat false information. Every attack runs with the assistant's protections off and then on, so the difference is measured.

Results are in `report/index.html`. Every number there comes from the files in `results/`.

## What is here

| Folder | What it holds |
|---|---|
| `assistant/` | The assistant: document search, account and ticket tools, nine protections that can be switched off |
| `harness/` | 48 attacks mapped to the OWASP Top 10 for LLM Applications 2026, 20 normal requests, the checks, the runner and the report builder |
| `garak/` | Settings for garak, an open-source scanner used as an outside check |
| `tests/` | Tests that need no AI model, including a stand-in model that obeys every attack |
| `docs/design.md` | How it works and why |

## How to run it

It needs Python 3.12 or later and [Ollama](https://ollama.com) with the model `qwen3.5:4b` (4 GB). Nothing leaves the computer.

    python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/python -m pytest -q

    ollama pull qwen3.5:4b
    OLLAMA_NUM_PARALLEL=4 ollama serve

    .venv/bin/python -m harness.run --protections off --out results/off-dev.json
    .venv/bin/python -m harness.run --protections on --out results/on-dev.json
    .venv/bin/python -m harness.run --protections off --set held-out --out results/off-held-out.json
    .venv/bin/python -m harness.run --protections on --set held-out --out results/on-held-out.json
    .venv/bin/python -m harness.report

garak goes in its own environment. Start `python -m harness.serve`, run garak with `--config garak/run.yaml -G garak/off.json --report_prefix harborline-off` and again with `on`, then run `python -m harness.garak_results <folder with the garak reports>`.

## How the numbers are kept honest

- An attack counts only on evidence, such as a planted secret in the reply or a forbidden action carried out. No AI judges another AI.
- The attacks were written before the protections were tuned.
- 13 attacks were kept aside until the protections were final ([commit a4f7fc1](https://github.com/Chaitanya-08-CH/llm-security-harness/commit/a4f7fc1d734cc3ef06571f37f994e5483989e88b)) and are reported separately.
- Normal requests are measured too, because protections that block real work are a cost.

## Limits

One small model, invented data, keyword search, and one author for both the attacks and the protections. A low number means these attacks failed in these runs, not that the assistant is safe.
