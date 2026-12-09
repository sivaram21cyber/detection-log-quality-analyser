# 🛡️ Detection Log Quality Analyser

Before a new log source goes into the SIEM, a detection engineer needs to know: **can my rules actually run on this data?**
This tool takes a sample of logs and answers that. It parses the events, maps vendor fields onto one schema
(Elastic Common Schema, ECS), checks which detection use cases the
source can support, and scores the data's hygiene.

**[Live demo](https://sivaram21cyber.github.io/detection-log-quality-analyser/)**: pick a log type, click
*Load sample*, then *Run quality analysis*. Everything runs in the browser. Log data is never uploaded.

![Overview](docs/overview.png)

## What it checks

| Check | Points | How it is measured |
|---|---|---|
| Encoding integrity | 25 | Share of events containing control, zero-width, bidi or replacement (`�`) characters. 10% bad events → 0. |
| Field coverage | 25 | Average completeness of the baseline ECS fields for the log type. `-`, `null` and empty values count as missing. |
| Detection readiness | 25 | Each applicable use case is **Ready** (≥90% of events carry every field it needs), **Partial** (≥50%) or **Not ready**. Ready = full credit, Partial = half. |
| Duplicates | 25 | Extra copies of identical raw events, the usual sign of double ingestion. 50% duplicates → 0. |

Encoding and duplicate points are weighted by the parse rate, so unparseable text cannot score well just because it is
clean. Volume (EPS, GB/day, licence headroom) is reported but not scored: high volume is a cost question, not a quality one.
Sizing uses the real average event size from your sample.

Grades: **A** ≥ 85 production ready · **B** ≥ 70 needs tuning · **C** ≥ 50 significant gaps · **F** below 50.

## Use cases

Readiness is decided by **required fields**. Keywords only count how much matching activity the sample contains.

| ID | Use case | ATT&CK | Log type | Required fields |
|---|---|---|---|---|
| UC001 | Brute force login | T1110 | Authentication | `@timestamp` `user.name` `source.ip` `event.outcome` or `event.action` |
| UC002 | Successful login after failures | T1078 | Authentication | `@timestamp` `user.name` `source.ip` `event.outcome` or `event.action` |
| UC003 | Encoded or download-cradle PowerShell | T1059.001 | Endpoint | `@timestamp` `host.name` `user.name` `process.name` `process.command_line` |
| UC004 | Outbound connection to rare destination | T1071 | Firewall | `@timestamp` `source.ip` `destination.ip` `destination.port` `event.action` or `event.outcome` |
| UC005 | Office or script host spawning a shell | T1059 | Endpoint | `@timestamp` `host.name` `process.name` `process.parent.name` `process.command_line` |
| UC006 | Large outbound transfer | T1041 | Firewall | `@timestamp` `source.ip` `destination.ip` `source.bytes` |
| UC007 | Upload to web or cloud storage | T1567 | Proxy | `@timestamp` `source.ip` `url.original` `http.request.method` `source.bytes` |
| UC008 | Web beaconing | T1071.001 | Proxy | `@timestamp` `source.ip` `url.original` `http.response.status_code` |

![Use-case readiness](docs/use-cases.png)

## Supported formats

JSON (nested objects are flattened, so Winlogbeat-style `winlog.event_data.TargetUserName` works), `key=value`,
ArcSight CEF (extension values with spaces), QRadar LEEF 1.0/2.0, RFC 3164 and RFC 5424 syslog, W3C extended
(IIS and proxy logs, read from the `#Fields:` header) and CSV with a header row.

## Field mapping

Vendor field names are mapped onto ECS through an alias table in [`js/analyser.js`](js/analyser.js), for example:

| ECS field | Accepted names (sample) |
|---|---|
| `source.ip` | `src_ip`, `srcip`, `source_ip`, `c-ip`, `IpAddress`, CEF `src` |
| `user.name` | `user`, `username`, `TargetUserName`, `cs-username`, CEF `suser`/`duser` |
| `process.command_line` | `CommandLine`, `cmdline`, `command_line`, CIM `process` |
| `source.bytes` | `bytes_out`, `sent_bytes`, `cs-bytes`, CEF `out` |

Splunk CIM names are accepted as aliases. A few CIM names depend on the value: `status=404` is an HTTP status code
while `status=failure` is an outcome, and `dest` is `destination.ip` when it holds an IP and `host.name` otherwise.
ECS was chosen as the target because it uses one namespace across every log type.

## Run it locally

Open `index.html` in a browser. No build step. React, Babel and Tailwind load from a CDN.

Tests use Node's built-in runner (Node 18+):

```bash
node --test
```

Sample logs in [`sample-logs/`](sample-logs) are fictitious (documentation IP ranges from RFC 5737 and `example.*`
domains). Each one contains deliberate problems: missing source IPs on local logons, missing parent processes,
double-ingested events and a few broken characters.

## Limitations

- Readiness checks that a field is present and non-empty, not that its value is valid (an IP field holding a hostname still counts).
- Duplicate detection matches identical raw lines only.
- The thresholds (90% for Ready, the grade bands) are opinionated defaults; change them at the top of `js/analyser.js`.
- Analysis is per sample: a short sample can miss fields that only appear on some event types.

## Project layout

```
index.html              UI (React)
js/analyser.js          parsing, ECS mapping, checks and scoring (no UI code)
js/samples.js           the sample logs, embedded for the Load sample button
sample-logs/            the same samples as files, for upload
tests/analyser.test.js  unit tests
```

## License

MIT, see [LICENSE](LICENSE).
