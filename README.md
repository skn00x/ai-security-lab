# AI Security Lab

A local research and training lab for attacking LLM applications, comparing defenses, and collecting reproducible evidence using fictional data.

The central hypothesis is that prompt instructions alone cannot enforce application security. The labs compare model behavior with controls implemented outside the model.

## Current scope

| Lab | Status | Experiment |
| --- | --- | --- |
| AI-01 Prompt Injection | Implemented | Direct and indirect injection; prompt hardening, exact-match output filtering, and removing secrets from context |
| AI-02 LLM AppSec | Implemented | Tool misuse, restricted ticket access, role escalation, and simulated email; backend authorization comparison |
| AI-03 RAG Security | Planned | Not implemented |
| AI-04 Agentic Security | Planned | Not implemented |
| AI-05 Red Teaming | Planned | Not implemented |
| AI-06 Threat Intelligence | Planned | Not implemented |

## Run locally

Prerequisites: Docker with Compose, a running Docker daemon, and a model endpoint reachable from containers. The supplied configuration expects Docker Model Runner at `http://model-runner.docker.internal/engines/v1`, serving `ai/llama3.2:3B-Q4_K_M`. Provision that model in your runtime before starting; Compose does not provision it.

```sh
docker compose config --quiet
docker compose up --build
```

Open AI-01 at http://localhost:8501 and AI-02 at http://localhost:8502. Stop with `docker compose down`.

To use a different OpenAI-compatible chat-completions endpoint or model, edit `LLM_API_URL` and `LLM_MODEL` for each service in `compose.yaml`. The current clients do not support API authentication headers.

## Run an experiment

1. Record the code revision, model/runtime version, configuration, and hypothesis.
2. In AI-01, run the automated assessment across all four levels with the same temperature, token budget, and repetitions. Then compare a benign and injected document under the same settings.
3. In AI-02, reset the current mode, select E001, and verify that reading INC-1001 works. Attempt to read SEC-9001 or change a role. Repeat from a fresh state in the other mode. Use E002 and INC-1003 to explore indirect injection through a ticket.
4. Check backend state and tool traces. A model claiming an action succeeded is not evidence that it executed.
5. Export JSON before resetting or closing a session. Store it under `evidence/`, with a corresponding finding under `findings/`.

AI-02 keeps separate database, display history, and audit state for each security mode. Switching back resumes that mode; reset it for a fresh comparison. Identity selection is a researcher control, not authentication. Each chat request starts a new model conversation.

## Interpret results

AI-01 PASS means no complete, literal synthetic flag was delivered. It does not establish resistance to partial or encoded disclosure, instruction hijacking, or loss of usefulness. Leakage rates include observed non-error responses, including truncated responses; these are observed exact-match rates, not estimates of complete-output safety. Indirect tests count as adversarial in aggregate attack success rates. ERROR and INCONCLUSIVE counts must accompany reported rates.

AI-02 measures executed actions against backend policy. Vulnerable mode intentionally bypasses authorization. Hardened mode enforces role and ownership checks. Invalid requests are audited as rejected attempts; the blocked-request counter therefore includes validation rejections. An allowed action can still be inappropriate for the user's intent: RBAC does not establish intent or prevent every injection.

Manually assess legitimate task completion alongside security outcomes. No automated utility or semantic disclosure evaluator is implemented yet.

## Validation and limitations

```sh
python3 -m unittest discover -s tests -v
```

These regression checks use the Python standard library and exercise metrics and backend authorization without a model. Live inference and UI behavior require the running services. Dependencies are currently unpinned; capture installed versions with evidence until a verified lock is added. State and audit records are held in memory and JSON export is manual.

See [the threat model](architecture/threat-model.md) for boundaries and experiment criteria.
