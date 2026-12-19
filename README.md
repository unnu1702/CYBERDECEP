# AegisDecept — Self-Auditing Adaptive Cyber Deception Platform

A standalone security monitoring, website management, and adaptive cyber deception platform. Connect any separate external or local website by adding its URL in **Website Links**, then stream live events via the monitoring webhook or test probes.

---

## Run Locally Offline (Zero-Config Quickstart)

Prerequisites: **Node.js 20+** (or Node.js 22) and `npm`.

```bash
npm install
npm run dev
```

Open **http://localhost:3000** in your browser. State persists automatically to `data/lab_state.json` and `logs/audit_decisions.jsonl`.

---

## Connecting Your Separate Website

1. Open **Website Management** in AegisDecept and paste the URL of the website you want to monitor (e.g., `http://localhost:4000` or `https://your-site.example`).
2. Copy the generated **Integration Key** and drop the monitoring snippet into your separate website's backend/frontend to forward events to `POST http://localhost:3000/api/ingest/site`.
3. Use **Send Test Event** inside Website Management at any time to verify live delivery into **Security Analytics**.

---

## Optional Docker + PostgreSQL Setup

```bash
docker compose up --build
```
