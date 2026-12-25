# HTML report

Every `agent-latch` report run also writes one HTML page. It holds everything the run produced, and it is a single local file that you open in a browser. The terminal prints its link as the last line:

```text
Full report (contains findings, share with care): file:///home/you/agent-latch/reports/my-agent-3f2a91c0.html
```

The page shows only what that one command ran. It keeps no history, and opening it sends nothing anywhere.

- [What the page shows](#what-the-page-shows)
- [Where the file goes](#where-the-file-goes)
- [Options](#options)
- [Static scan and runtime report together](#static-scan-and-runtime-report-together)
- [Safety and sharing](#safety-and-sharing)
- [What it is not](#what-it-is-not)
- [Troubleshooting](#troubleshooting)

## What the page shows

The page covers everything the terminal prints after a scan, plus the detail that the terminal leaves out. It opens as a short summary; click a line for its detail. Printing opens every line.

| Section | Contents |
|---|---|
| Header | What ran, when, the scan target and runtime run, the agent manifest, the dependency audit. When `--fail-on` is set, or the run exits with something other than `0`, a box explains the exit code and the reasons. The page never says a run passed. |
| Counts | Static and runtime finding counts by severity, the audit-trail verdict, and how many gates have findings or are inconclusive. Coverage notes and gate errors are counted apart from findings. |
| 01 Findings | What could not be checked is listed first: incomplete checks, gate errors, files not analysed, gates that did not run, and an audit trail that is not intact. Then one line per finding, with its severity, title and location; repeats of the same rule and title share a line. Critical, high and unknown-severity findings are listed, and each lower severity folds into one line. If there are none of those, the most severe level present is listed. Search and filters by source, severity and gate list every match. An open line shows the rule, location, message, OWASP categories, gate and evidence. A static finding also has its confidence and verdict. A runtime finding also has its outcome, tool, event, the gate's own fields and its fingerprint. |
| 02 Gates | Two closed groups: gates with findings or incomplete checks, and the rest. Each row has the gate's outcome, its detectors, its OWASP and EU AI Act references, and a state for the static scan and the runtime. The states are `findings`, `no findings`, `inconclusive`, `no checks`, `not run`, `not installed` and `disabled`. |
| 03 Details | Run information (versions, report formats, targets, suppressed and hidden counts, run ID, monitor-only mode). Files scanned (what was read, skipped and why, files that did not parse). The dependency audit. The runtime gates that ran, with their events, errors and plugin package. The audit trail, record by record, with the head and anchor digests. Gate results that are not findings (checks with no finding, per-scan summaries, results suppressed by policy). The recorded MCP traffic from `events.csv`, without message excerpts. The OWASP Agentic Top 10 mapping with the static rules for each category. |

`--min-severity` decides which findings the page lists. The gate tables still count the ones it left out and says how many, so a gate is never shown as clean because its findings were hidden.

The traffic is read only from `events.csv` beside the results file, and only rows of the same run are shown. If you moved it with `import-logs --events-csv`, put a copy there under that name.

A gate with no findings means only that its checks found nothing. It does not mean the agent is safe, and the page says so. Neither does a page with no findings.

## Where the file goes

| Run | File |
|---|---|
| `agent-latch scan PROJECT` | `~/agent-latch/reports/<project>-<hash>.html`. One file per target, replaced on the next scan of the same target. |
| `agent-latch --runtime-result RUN/gate-results.csv` | `RUN/report.html`, beside the results file. |
| `agent-latch scan PROJECT --runtime-result RUN/gate-results.csv` | `RUN/report.html`, beside the results file. |

The file is never written inside the scanned project, so it cannot end up in a commit or in the next scan. A runtime report on its own scans no project: it reads the optional `PATH` only to match tool names to functions, so its page always goes beside the results. For a static scan or a combined run:

- When the runtime results are inside the project (for example a `runtime-logs/` folder in the repository), the page goes to `~/agent-latch/reports/` instead.
- When `report.html` is itself a file of this run (the `--output` of another format, or an input such as `--ledger`), the page also goes to `~/agent-latch/reports/`. The default page never replaces such a file.
- When that folder is inside the project too, for example when you scan your home folder, no page is written. A note says so. Choose a place with `--format html --output FILE`.

## Options

| Option | Effect |
|---|---|
| (none) | The usual report in the chosen `--format`, plus the HTML page in its default place. |
| `--no-html` | Do not write the page. |
| `--format html --output FILE` | Write the page to `FILE`. The terminal still shows the usual report. |
| `--format html` | Write the page alone to stdout as UTF-8, for example `agent-latch scan . --format html > report.html`. Summaries go to stderr. |

`--no-html` and `--format html` cannot be used together. The page never changes the exit code. If the default page cannot be written, a warning is printed and the exit code stays the same. With `--format html` the page is the report, so a write failure exits `2`, as it does for JSON and SARIF. A run that ends in a scan or configuration error (exit `2`) writes no page.

## Static scan and runtime report together

`agent-latch scan PROJECT --runtime-result RUN/gate-results.csv` scans the project and reads the runtime results in one run. Add `--ledger` and `--anchor`, or `--database`, to check the audit trail as well.

- Text output shows both reports, each with its own failure summary.
- `--format json` writes one document, `agentlatch.assessment/1` ([schema](assessment-schema.json)). It contains:
  - the static report (`agentlatch.report/1`) and the runtime report (`agentlatch.runtime-report/1`, [schema](runtime-report-schema.json)), each unchanged;
  - a per-gate rollup;
  - `result`, with the exit code and why the run failed.
- SARIF and text `--output` are refused. For those, run the two reports separately.
- The exit code is the worse of the two reports' codes. An audit trail that fails verification exits `1`, even with `--fail-on none`.

The HTML page is a view of that same assessment document, so a dashboard can read the JSON and show the same things. `agent-latch --runtime-result CSV --format json` writes the runtime report on its own.

## Safety and sharing

- **Self-contained.** The style and script are inside the page. It loads no fonts, scripts or images from the network, and a Content-Security-Policy built from hashes allows nothing else to load or run (`default-src 'none'`). Links in the footer only open when you click them.
- **Scanned text stays text.** Paths, evidence and messages come from the scanned project, which may be hostile. The data is embedded as escaped JSON and written to the page as plain text, so it cannot add markup or script.
- **Known paths are shortened.** The scan target becomes its folder name and the manifest a path inside it. The results file becomes `run-folder/gate-results.csv`, and the ledger and event store keep only their file names. Folders of the run's own files, the working folder and your home folder are removed from messages and evidence, and audit-trail and gate-coverage messages keep only file names. Only these known places are covered. Any other absolute path stays as written: one quoted from the project's code in a finding, or one in text a gate or an MCP server wrote. Such a path can show a user name or folder layout.
- **Private file.** The page is written with mode `0600` on macOS and Linux, and it is renamed into place, so a link planted at `report.html` is replaced, not followed.
- **Share with care.** The built-in rules leave out or redact the secrets they recognize, and the excerpts in `events.csv` are not copied to the page. Redaction works on known patterns, so it can miss a secret, and text from a plugin gate is shown as the plugin wrote it. The page also contains file names, code context, tool names and findings about the project. Review the whole page before you send it to anyone. Send the file itself: a link served from `127.0.0.1` only works on your machine.

## What it is not

- Not a dashboard: it shows one run and keeps no history.
- Not a compliance report: the OWASP and EU AI Act references are informational.
- Not a security guarantee: it shows what AgentLatch's checks found, and they cover only part of the risk. See [Important limitations](../README.md#important-limitations).

## Troubleshooting

| Message | Meaning |
|---|---|
| `Note: no HTML report was written: its default location is inside the scanned project, or is a file of this run.` | You scanned a folder that contains `~/agent-latch/reports/` (or the runtime run folder), or the page would have replaced a file this run reads or writes. Pass `--format html --output FILE` with a path outside it. |
| `Warning: could not write the HTML report to …` | The folder is not writable, or a file is in the way. The scan result and exit code are unaffected. |
| No `Full report` line | `--no-html` was given, `--format html` wrote the page to stdout, or the run ended with exit `2`. |
| The page is blank | The browser blocked the inline script. Open the file directly, not through a viewer that rewrites pages, and do not edit the file: changing the style or script breaks its hashes, and the browser then refuses to run them. |
