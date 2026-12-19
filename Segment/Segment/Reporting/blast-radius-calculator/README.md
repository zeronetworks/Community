# Blast Radius Calculator

The Blast Radius Calculator answers one question: **if a host in your environment were
compromised, which other hosts and ports could it reach, and which of those paths would
Zero Networks block?**

It simulates a network scan launched from a single source host. For every managed
destination it evaluates the protection rules that are actually in effect and reports
which ports would be reachable and which would be blocked.

> **No active scanning.** The calculator never connects to a destination. It sends no
> packets, runs no port scans, and opens no connections to your hosts. Every verdict is
> derived from Zero Networks platform data retrieved through the read-only Zero Networks
> API.

## Requirements

- **uv**, installed from <https://docs.astral.sh/uv/>. uv also fetches the required Python
  version (3.11 or newer) automatically, so no separate Python install is needed.
- **A Zero Networks API token.** A read-only token is sufficient. Generate one in the
  Zero Networks portal under **Settings → Integrations → API**, then paste it into `.env`
  (see Setup).

## Setup

```bash
cp .env.example .env
```

Open `.env` and set `ZN_API_KEY` to your token. The other variables are optional:

| Variable | Required | Meaning |
|---|---|---|
| `ZN_API_KEY` | yes | Zero Networks API token (JWT). Unless `ZN_ENV_NAME` is set, the environment name used for the output and data folders is read from the token. |
| `ZN_BASE_URL` | no | Portal base URL. Defaults to `https://portal.zeronetworks.com`. |
| `ZN_ENV_ID` | no | For MSP tokens that span several environments. When set, a `zn-env-id` header is sent with every request to target that environment. |
| `ZN_ENV_NAME` | no | Name for the `data/` and `output/` folders. Defaults to the environment name in the API token; set it only if the token doesn't carry one. |

There is no install step. The script declares its dependencies inline, and `uv` installs
them the first time it runs.

## Usage

```bash
uv run blast_radius_calculator.py --sourceHost SERVER01.corp.example.com
```

`--sourceHost` must match a host known to Zero Networks. Pass the full FQDN if a short
name matches more than one host.

The first run for an environment fetches a snapshot of its assets and rules. On a large
environment this can take several minutes. The snapshot is cached under `data/`, so
later runs on the same day reuse it and simulate a different source host in seconds. If
a fetch is interrupted, re-running resumes from the last completed stage. Use `--refresh`
to fetch a new snapshot, or `--snapshot PATH` to analyze an existing snapshot file
entirely offline.

To check a single result against the portal without writing any files:

```bash
uv run blast_radius_calculator.py --sourceHost SERVER01.corp.example.com --debugLogicAgainstTargetHost FILESERVER02.corp.example.com
```

This prints a trace for one source and target pair: both hosts' protection status and
enforcement, the target's inbound rules whose remote side covers the source, and one line
per port with its verdict (`ALLOW` or `BLOCK`), the reason, the deciding rule ID and the
listening process. It shows at most 40 ports. Use `--ports` or `--excludeEphemeral` to
narrow a host with many dynamic RPC ports, or run without the flag to get every port in
the CSV.

To use a different credentials file, for example one per environment:

```bash
uv run blast_radius_calculator.py --sourceHost SERVER01.corp.example.com --envFile prod.env
```

### Flags

| Flag | Default | Effect |
|---|---|---|
| `--sourceHost HOST` | required | Hostname or FQDN to simulate the scan from. Must exist in Zero Networks. |
| `--ports LIST` | every listening port | Only evaluate these ports, e.g. `445,3389,8000-8010`. |
| `--excludeUdp` | off | Skip UDP listening ports. |
| `--excludeEphemeral` | off | Skip ports at or above 49152. These are usually per-boot dynamic RPC ports rather than standing services. |
| `--includeInactive` | off | Include assets the platform marks as inactive, such as stale directory objects. |
| `--includePendingRules` | off | Treat AI-suggested rules that are awaiting review as if they were already enforced. Useful as a what-if. |
| `--refresh` | off | Re-fetch the environment snapshot even if today's copy is cached. |
| `--snapshot PATH` | none | Analyze an existing snapshot file instead of fetching. Fully offline. |
| `--debugLogicAgainstTargetHost HOST` | none | Print a per-port reachability trace for one destination (up to 40 ports) and exit without writing output files. See Usage. |
| `--outputDir DIR` | `output/` in the project folder | Root directory for results. Results are written into an `<environment>/<date>/` subfolder. |
| `--batchSize N` | `10` | Maximum number of concurrent API requests while fetching. The Zero Networks API does not rate-limit clients, so the calculator throttles itself to keep the load on your environment modest. Raise it only to speed up a first fetch on a large environment. |
| `--requestDelay SECONDS` | `0.1` | Pause each concurrent worker for this long after every API request. Together with `--batchSize` this caps the request rate at roughly `batchSize / requestDelay` per second. `0` disables the pause. |
| `--verbose` | off | Log HTTP requests and rule-matching detail as well as progress. |
| `--envFile PATH` | `.env` in the project folder | Credentials file to load. Relative paths are resolved from the current directory. |

### Environment variable

| Variable | Effect |
|---|---|
| `BRC_PROJECT_ROOT` | Overrides where `.env`, `data/` and `output/` live. By default they live beside `blast_radius_calculator.py`. |

## Output

Results are written to `output/<environment>/<date>/`, where `<date>` is the run date in
UTC. Within that folder, `<host>` is the source host's FQDN, with any character outside
letters, digits, `.`, `_` and `-` replaced by `_`:

- **`<host>-blast-radius-<date>-report.md`** — the summary report, which counts hosts
  rather than individual port checks. Every count is shown with its percentage, so you can
  judge severity as well as size. Start here. Its sections are:
  - **Summary**: a few sentences stating how far the source host could reach.
  - **Reachable Hosts by Protection Status**: how many hosts in each protection status the
    source can reach, on any port and on privileged ports.
  - **Privileged Ports This Host Could Reach**: reachable privileged ports by port and by
    host.
  - **What to Fix**: the allow rules that open segmented hosts, segmented hosts reachable on
    service ports, hosts that are not yet segmented, and unmonitored hosts.
  - **Trend**: appears once earlier runs exist, comparing reachability across runs.
  - **Caveats**: what the simulation does and does not account for.
- **`<host>-blast-radius-<date>.csv`** — one row per simulated probe (each destination host
  and port pair). See the column list below.
- **`<host>-blast-radius-<date>-privileged-exposure.csv`** — one row per reachable
  privileged port on each destination host, with the service name and the rule or rules
  that allowed it.
- **`<host>-blast-radius-<date>-segmented-remediation.csv`** — one row per segmented host
  that is still reachable from the source, with its open service ports and open ephemeral
  ports.
- **`<host>-blast-radius-<date>-data.json`** — the same figures as the report, as JSON for
  dashboards, comparisons and other tooling. Every number comes from the same aggregation
  as the report. Field guide:
  - Top-level keys: `schema_version`, `run_date`, `environment`, `snapshot_taken` (the raw
    snapshot timestamp), `source` (the source host's `host`, `asset_id` and `status`),
    `summary`, `protection_status`, `by_port`, `segmented_rules`, `hosts` and `caveats`.
  - Percentages are floats from 0 to 100, rounded to 2 decimals. Each `_pct` field sits
    beside its count, and a zero denominator gives `0.0`.
  - Status keys are `segmented`, `learning_with_blocks`, `learning`, `monitored` and
    `unmonitored`. Every status key is always present, with zeros where there are no hosts.
  - `by_port.tcp` and `by_port.udp` are keyed by port number as a string (for example
    `"445"`). They cover the privileged ports in the report, including ports blocked on
    every host.
  - `segmented_rules` is the full list behind the report's rule table, with ports as
    `port/proto` strings.
  - `hosts` is keyed by destination hostname and lists every destination, including
    hosts with nothing reachable.
  - `caveats` holds the assumed hosts and ports, the count of uncertain rows, whether
    break-glass is active, and the number of OT switch rules.

**Privileged ports** are the ports your environment marks as privileged in Zero Networks,
plus common administrative, directory and database ports (for example SMB, RDP, WinRM,
SSH, LDAP, Kerberos, DNS, SQL Server and PostgreSQL).

Each run also writes a trend file to `data/<environment>/trend-<date>.json`. Later reports
use these files to show how reachability has changed over time.

### CSV columns

| Column | Meaning |
|---|---|
| `SourceHost`, `SourceAssetId`, `SourceAssetStatus` | The source host and its monitoring status. |
| `DestHost`, `DestAssetId`, `DestAssetStatus` | The destination host and its monitoring status. |
| `DestEnforcementState` | `enforcing`, `blocks-only` (learning with blocks), or `not-enforcing`. |
| `Port`, `Protocol` | The destination port and protocol (TCP or UDP). |
| `Succeeded` | `TRUE` or `FALSE`: would this probe reach the port? |
| `Verdict` | `allowed` or `blocked`. |
| `Reason` | Why the verdict was reached: `no_enforcement`, `allowed_by_rule`, `blocked_by_rule`, `no_allow_rule`, `no_default_deny`, `outbound_default_allow`, `outbound_restricted`, or `break_glass`. |
| `Uncertain` | `TRUE` when a rule entity cannot be resolved from stored data and the verdict could change on the agent. |
| `MatchedRuleIds` | The rule or rules that decided the verdict. Use these to find the rule in the portal. |
| `PortSource` | `listening` (observed by the agent) or `assumed` (no agent; a standard port set was used). |

## How reachability is decided

A rule is installed on one host and filters one direction, so traffic must survive **both**
the source's outbound policy and the destination's inbound policy:

```
reachable(src → dst : port)  ==  passes(src, outbound)  AND  passes(dst, inbound)
```

Within one side, **BLOCK always beats ALLOW**. There is no rule ordering or priority. What
happens when no rule matches depends on the host's enforcement state:

| Destination state | What is enforced |
|---|---|
| Unmonitored, unprotected | Nothing. Every listening port is reachable. |
| Learning | Nothing. The platform is observing and building rules. |
| Learning with blocks | Block rules are live, but there is no default deny. |
| Segmented | Default-deny inbound. Only explicit allow rules get through. |

Outbound defaults to allow unless the source asset is explicitly outbound-restricted.

The snapshot stores each asset's **effective** rules. The Zero Networks platform resolves
builtin groups and Active Directory / organizational-unit ancestry on the server side, so
the calculator does not have to work out which rules apply to a host from scratch. For
each rule, it decides whether the rule's remote side covers the other party, and whether
the port, protocol and process scoping match.

### Rule definitions are shared

An environment typically applies a small number of distinct rules to a large number of
assets. The snapshot stores each distinct rule definition once, and each distinct
combination of rules once, rather than keeping a copy per asset. This keeps the snapshot
small even for large environments.

## Accuracy limits

The calculator models policy, not packets. Keep these limits in mind:

- **Unmonitored destinations have no agent**, so no listening-port data exists for them.
  They are evaluated against a standard high-risk port set, combined with the environment's
  privileged ports. Every such row is marked `PortSource=assumed`. Those ports may not
  actually be open.
- **FQDN, domain-pattern and cloud-service-tag rule entities** resolve on the agent at
  enforcement time and cannot be evaluated from stored data. Affected rows are marked
  `Uncertain=TRUE` rather than guessed either way.
- **Process scoping is only evaluated for inbound rules.** An outbound rule scoped to a
  specific local process is treated as if it applies to any process on the source host.
  Outbound results can therefore be more permissive than the platform enforces.
- **Break-glass bypasses the firewall entirely.** When it is active, the report says so at
  the top, and its results reflect the bypass rather than the configured policy.
- **OT/IoT switch ACLs are implemented but have not been validated against a live OT
  estate.** Validate OT results before relying on them.
- **Stateful return traffic is not modelled.** Only the connection-initiating direction is
  evaluated, which is what a scan tests.
- **Network controls outside Zero Networks are not visible.** Network firewalls, routers
  and cloud security groups can block traffic that policy alone would allow. The
  calculator does not account for them.

## Verifying a result

Every allowed row names the rule that permitted it in `MatchedRuleIds`. To check one by
hand:

1. Run `--debugLogicAgainstTargetHost` for the destination to see the full reachability trace.
2. Or open the destination's inbound rules in the portal and confirm that the rule exists,
   that its remote side covers the source, and that its port, protocol and process scoping
   match.

Aggregate numbers can look plausible even when a single decision is wrong. Checking
individual destinations is the strongest evidence that the results are correct.

## Privacy

All processing happens locally. The calculator talks only to the Zero Networks API and
writes everything to your local disk. Nothing is sent to any other service.

The `output/` and `data/` folders contain your environment's host names, asset IDs and rule
data. Treat them as sensitive. Do not commit them to source control, and share reports
only through channels appropriate for your environment. The `.gitignore` in this folder
excludes `.env`, `*.env`, `data/` and `output/`.

## Development

Run the test suite:

```bash
uv run --no-project --with pytest --with httpx --with python-dotenv pytest -q
```

## Layout

| File | Role |
|---|---|
| `blast_radius_calculator.py` | Entry point. Run this with `uv run`. |
| `blast_radius/cli.py` | Command-line parsing and orchestration. |
| `blast_radius/zn_client.py` | Zero Networks API client: authentication, pagination, retries and concurrency. |
| `blast_radius/zn_model.py` | Zero Networks enums and asset classification. |
| `blast_radius/_paths.py` | Resolves the project root for `.env`, `data/` and `output/` (see `BRC_PROJECT_ROOT`). |
| `blast_radius/snapshot.py` | Fetches, caches and resumes the environment snapshot. |
| `blast_radius/entities.py` | Resolves rule entity IDs (groups, builtins, subnets) into coverage tests. |
| `blast_radius/evaluate.py` | The reachability engine. Pure logic with no I/O. |
| `blast_radius/ports.py` | Chooses which ports to evaluate for each destination. |
| `blast_radius/analyze.py` | Turns a snapshot and a source host into probe rows. |
| `blast_radius/report.py` | Markdown report, JSON data file, privileged-exposure and remediation CSVs, and trend file. |
| `tests/` | Unit tests. |

## License

Distributed under the Zero Networks Community License — see the repository's LICENSE file.
