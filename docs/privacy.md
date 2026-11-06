# Privacy

**Svalinn sends no data about your code or your app anywhere.** It has no telemetry, no update
check and no account. (Installing it, or building the scanner image, downloads packages and base
images from their registries, like any install; the scan itself makes no connection.)

* **Static scans are offline.** The scanner runs in a container with networking disabled, and a test
  traces every network connection the container tries to make (there are none).
* **Probes only talk to the app you point them at.** `svalinn probe` sends signed requests to
  your app's address from your machine. Non-private addresses are refused unless you assert you own
  the target and that it is not production.
* **Evidence stays local.** Raw responses are kept on your disk (mode 0600, 7-day TTL), real-secret
  patterns are redacted when captured, and nothing is uploaded unless you upload it.

**Your own app's traffic is yours.** During a probe, your app does what it normally does: if it
calls a hosted LLM provider, that provider receives the test prompts and the synthetic canaries
(random strings Svalinn generated; no real data), under your provider account and terms. If you do
not want that, point the app at a local model (Ollama, vLLM) for the probe. Svalinn cannot see
or stop traffic that your app, your libraries or your tools send.

In CI, the GitHub Action sends nothing about your code either; GitHub itself sees your workflow's
logs and summary and, on a push to the default branch, the SARIF (uploaded by default; set
`upload-sarif: "false"` to turn it off).
