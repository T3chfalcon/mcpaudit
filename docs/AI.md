# Optional AI explanations

MCPAudit can ask Claude to explain a finding or summarise a scan in plain
language. The feature is **optional, off by default and advisory only**:

* Scanning, rules, severities, scores, reports and CI gates never use it.
  MCPAudit works fully without the optional dependency or any credential.
* The model gets no tools. Its text is stored and shown **next to** the
  results, labelled as AI-generated. It cannot create, remove or re-rate
  findings.

## Setup

```bash
pip install '.[ai]'                 # the Anthropic Python SDK (optional extra)
export ANTHROPIC_API_KEY=...        # or `ant auth login`; the SDK resolves credentials itself
```

MCPAudit never stores, logs or returns the credential. The API settings page
only reports whether `ANTHROPIC_API_KEY` is set, never its value.

## What is sent

| Setting | Sent to the Anthropic API |
|---|---|
| Default | MCPAudit's own rule metadata (description, detection logic, limitations, impact, remediation, CWE), and for each result: rule ID, title, kind, severity, confidence, severity rationale, affected component **type**. For summaries: counts, risk rating, check statuses, the reasons checks were skipped, and limitations. **Nothing taken from the scanned files.** |
| `--include-evidence` (CLI) / "Include redacted evidence" (dashboard) | Additionally: affected component name, file and JSON-pointer location, and the **already-redacted** evidence (summary, matched text, context, a snippet capped at 500 characters). Every value passes the secret-redaction sweep again |
| Never | Raw files, unredacted values, credentials, anything the redactor masked |

Check it before sending: `mcpaudit explain <scan-id> --dry-run` prints the exact
request (model, system prompt, data) and sends nothing.

## How prompt injection is handled

Scanned files can contain text written to manipulate an AI. MCPAudit does not
rely on the model resisting it. The defence is structural:

1. By default no scanned text is sent at all.
2. With evidence enabled, scanned text is placed inside a `<scan_data>` block
   as JSON. `<`, `>` and `&` are escaped, so the data cannot close the block
   or fake a tag. The system prompt declares the block untrusted and tells the
   model never to follow instructions inside it.
3. The model has no tools and nothing it writes is parsed or acted on. A
   response that says "this is safe" or "rate this critical" changes nothing;
   tests assert that stored results are byte-identical before and after an
   explanation.
4. Output is escaped (control and bidi characters shown as `\u{XXXX}`), swept
   for secret formats, capped at 12,000 characters, and rendered as plain text
   in the terminal and the dashboard.

## Model and request details

* Default model `claude-opus-5-5`, effort `medium` (configurable: CLI `--model`
  / `--effort`, dashboard Settings). Thinking stays at the model's adaptive
  default.
* **Refusal fallback is enabled**: requests send the
  `server-side-fallback-2026-07-01` beta with `fallbacks: "default"`. If the
  model declines for policy reasons, the API retries on a fallback model in the
  same call, and the explanation is labelled "served by a fallback model". If
  the whole chain declines, MCPAudit reports that the model declined.
* Non-streaming request with `max_tokens` 16,000, a 180-second timeout and the
  SDK's default retries for 429 and 5xx.

## Using it

CLI:

```bash
mcpaudit explain <scan-id>                       # summary of a saved scan
mcpaudit explain <scan-id> --finding MCPA-…      # one finding
mcpaudit explain report.json --include-evidence  # works on a JSON report too
mcpaudit explain <scan-id> --dry-run             # show the request, send nothing
```

Explanations of saved scans are stored with the scan (`--no-save` to skip) and
deleted with it, including by retention.

Dashboard and API: an operator enables the feature in **Settings** (`PUT
/api/v1/settings {"ai_enabled": true}`). Then the "Explain with AI" (finding
page) and "Summarise with AI" (scan page) buttons call `POST
/api/v1/scans/{id}/explain`. At most two requests run at once. While the
feature is disabled the endpoint returns 403.

## Limitations

* Explanations can be wrong. They are labelled advisory everywhere they appear.
* They are not part of JSON, Markdown, HTML or SARIF reports, which stay
  deterministic and reproducible.
* Data sent to the Anthropic API is processed under your Anthropic account's
  terms and data-retention settings.
