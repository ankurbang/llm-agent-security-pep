# LLM Agent Security: Deterministic PEP, RASR Guard & Groq Prototype

Repository for **Ankur Bang** (`mr.ankurbang@gmail.com`) — [github.com/ankurbang](https://github.com/ankurbang).

## Structure
- `paper/main.tex` — LaTeX paper covering threats, defenses, evaluation metrics, Residual Argument and Sink Risk (RASR), and reference architecture.
- `src/agent_guard/pep.py` — Deterministic Policy Enforcement Point (PEP), provenance tracking, RASR argument/sink checks, and memory guard with snapshot/rollback.
- `src/agent_guard/groq_agent.py` — Quarantined reader and privileged planner wired to the Groq SDK.
- `api/evaluate.py` — Vercel Python serverless endpoint (`/api/evaluate`).
- `public/index.html` — Lightweight browser UI for testing policy evaluations.

## Environment Variables
Set `GROQ_API_KEY` in your local shell or Vercel Project Settings.
