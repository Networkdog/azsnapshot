# azsnapshot

Exhaustive **Azure configuration & governance snapshot** in a single Python file with
minimal dependencies. It extracts *everything your identity can read* about how your
Azure estate is **configured and governed** — across the whole tenant plus **Microsoft
Entra ID** — bundles it into **one ZIP**, and uploads it to a Storage Account via a
**container SAS URL**.

It is designed to be the foundation for later tools: virtual-network topology diagrams,
resource-relationship graphs, a resource explorer, configuration diagnostics, or a
Defender-for-Cloud–style CSPM. The snapshot is plain JSON/NDJSON, so anything can consume it.

> **It never reads data.** No storage blob/file/queue/table contents, no database rows,
> no Key Vault secret/key/certificate **values**, no logs, no messages, no cost line items.
> Every call is a **GET**; the tool never invokes `listKeys` / `list-secrets`-style POST
> actions, and secret-bearing fields are redacted before writing.

---

## Quick start

The tool authenticates with `DefaultAzureCredential`, so in most environments you just need
to be signed in (`az login`) — or run it where a managed identity is available.

### Azure Cloud Shell — zero install, one line

Cloud Shell is already signed in and ships with Python + `curl`, so nothing needs to be
installed. Pipe the script straight from GitHub (it then auto-installs its two dependencies).

**A. Collect and upload — one line.** Mints a short-lived user-delegation SAS for your
container and runs the snapshot. Set `ACCT`/`CONT` to your storage account and container (you
need **Storage Blob Data Contributor** on the account):

```bash
ACCT=<acct>; CONT=<container>; curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py | AZSNAP_SAS_URL="https://$ACCT.blob.core.windows.net/$CONT?$(az storage container generate-sas -n $CONT --account-name $ACCT --permissions acw --expiry $(date -u -d '+8 hours' '+%Y-%m-%dT%H:%MZ') --https-only --auth-mode login --as-user -o tsv)" python3 - --resume
```

Each table is uploaded as a gzipped file as soon as its collector finishes and then deleted
locally, so the run needs almost no disk and everything collected so far is already durable if
the Cloud Shell session is recycled — see [Output](#output).
The SAS is generated inside the line, so the token itself never reaches your shell history,
and `--resume` makes the exact same line safe to re-run if the session drops.
If the container doesn't exist yet, create it once with
`az storage container create -n <container> --account-name <acct> --auth-mode login`.

No data-plane RBAC on the account? Drop `--auth-mode login --as-user` from that line and the
CLI signs the SAS with the **account key** instead (needs `listKeys`, i.e. Contributor on the
storage account). See [Generating a container SAS](#generating-a-container-sas).

**B. Large tenant / fast inventory** — same upload, skips the exhaustive per-resource stage:

```bash
ACCT=<acct>; CONT=<container>; curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py | AZSNAP_SAS_URL="https://$ACCT.blob.core.windows.net/$CONT?$(az storage container generate-sas -n $CONT --account-name $ACCT --permissions acw --expiry $(date -u -d '+8 hours' '+%Y-%m-%dT%H:%MZ') --https-only --auth-mode login --as-user -o tsv)" python3 - --resume --resource-detail arg-only --no-diagnostics
```

**C. No storage account at all** — build the ZIP in your Cloud Shell home directory instead of
uploading:

```bash
curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py | python3 - --dry-run --out ~
```

It prints the absolute path of the ZIP (e.g. `/home/<you>/azsnapshot-<tenant>-<timestamp>.zip`).
Paste that path into the Cloud Shell toolbar under **Manage files → Download** to pull it to
your machine.

If you already have a SAS URL, pass it directly instead:

```bash
curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py \
  | python3 - --sas-url "https://<acct>.blob.core.windows.net/<container>?<SAS>"
```

To keep that SAS out of your shell history, pass it as an environment variable — prefix it on
the Python side so the piped process inherits it:

```bash
curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py \
  | AZSNAP_SAS_URL="https://<acct>.blob.core.windows.net/<container>?<SAS>" python3 -
```

### Local (or any machine that has the file)

```bash
# 1) Sign in (skip in Azure Cloud Shell — you're already signed in)
az login

# 2) Run it (one line). Uploads the ZIP to your container SAS URL.
python3 azsnapshot.py --sas-url "https://<acct>.blob.core.windows.net/<container>?<SAS>"
```

Write the ZIP locally without uploading:

```bash
python3 azsnapshot.py --dry-run --out .
```

On a clean machine the tool **auto-installs** its two dependencies (`azure-identity`,
`requests`) on first run. To disable that, pass `--no-auto-install` and install manually:

```bash
python3 -m pip install -r requirements.txt
```

---

## What it collects

**Layer 1 — Azure Resource Graph (KQL), in parallel** — *every queryable ARG table*
- Tenant hierarchy: management groups, subscriptions, resource groups
- All resources with full properties, SKU, identity, tags, zones, kind
- Governance queried as **whole tables** so no subtype is missed: RBAC
  (`authorizationresources`: role assignments/definitions, classic admins, deny assignments),
  Policy configuration (`policyresources`: assignments, definitions, set definitions,
  exemptions, metadata), Microsoft Defender for Cloud (`securityresources`: secure scores,
  assessments, sub-assessments, regulatory compliance, Defender plans, alerts)
- Advisor, resource & service health, backup / business-continuity, guest configuration,
  patch assessment, maintenance, Kubernetes configuration, extended locations, deployment
  stacks, feature registrations, capabilities
- Networking (extended) + **DNS record sets**; compute/VMSS instances, AKS fleets, Service
  Fabric, App Service config, Batch, Kusto, Elastic SAN, community galleries, Azure Virtual
  Desktop, Chaos Studio, Edge Order, IoT security, Azure DevOps, and multicloud (AWS connector)
  inventory
- Excludes only change-history/event streams (`*changes`, fired alerts, patch-install runs)
  and the per-resource compliance-evaluation stream (`policyStates`, potentially millions of
  rows — summarized separately via the Policy compliance REST call). Add any omitted table
  with `--queries-dir`
- Scales to hundreds of thousands of rows: every table is paged (1000/page via `$skipToken`)
  and streamed straight to disk, so memory stays flat

**Layer 2 — Exhaustive ARM REST (batched, parallel)**
- A full authoritative **GET on every resource** at its latest API version (captures details
  Resource Graph may normalize or omit)
- **Child sub-resources** not returned inline by the parent (SQL databases/failover/auditing,
  Storage service configs & lifecycle policies, Cosmos databases/containers, App Service
  config/slots/settings, Key Vault object metadata)
- **Diagnostic settings** for every resource
- **Resource locks**, **management-group hierarchy**, **provider registrations**,
  **budgets**, a **Policy compliance summary**, and **Microsoft Defender for Cloud settings**
  (plans/pricings, auto-provisioning, settings, workspace) — configuration the
  `securityresources` graph table does not expose. Skip with `--no-defender-settings`

**Layer 3 — Microsoft Entra ID (Microsoft Graph)** — split into two tiers so the **default run
collects no personal data**:

- **Tenant configuration** *(on by default; no personal data)* — organization, verified
  domains, authorization / authentication-methods / admin-consent / permission-grant /
  cross-tenant-access policies, security defaults, directory settings, subscribed licenses
  (SKUs), directory role **definitions** and templates, **Conditional Access** policies and
  named locations. This tier holds only tenant-wide configuration (Conditional Access may
  reference opaque principal object-IDs, but never names, emails or memberships). Skip it with
  `--no-entra-tenant`.
- **Directory principals** *(opt-in with `--include-entra`; personal data)* — users, groups
  (+ memberships), service principals, application registrations, directory roles,
  administrative units, OAuth2 permission grants, directory role **assignments**, and **PIM**
  eligible/active assignments. Off by default.

If a Graph permission is missing, that collector is skipped with a warning (the run continues).

---

## Required access

| Purpose | Least-privilege role |
| --- | --- |
| Resources, config, RBAC, Policy, exhaustive GET | **Reader** at the tenant root management group (or per subscription) |
| Defender for Cloud data & settings | **Security Reader** (or **Reader**) |
| Microsoft Entra ID tenant config (Layer 3, on by default) | Microsoft Graph **Directory.Read.All** + **Policy.Read.All** (read-only; no personal data). Missing permissions are skipped with a warning |
| Microsoft Entra ID directory principals (opt-in `--include-entra`) | Additionally **RoleManagement.Read.Directory** for directory role assignments / PIM |
| Key Vault object metadata (opt-in, `--include-keyvault-metadata`) | **Key Vault Reader** (data-plane; names/expiry only, never values) |
| Upload destination | A **container SAS** with `Create`, `Write`, `Add` (and `List`) permissions |

---

## Generating a container SAS

Grant only what upload needs, and keep it short-lived:

```bash
# Create the destination container (once)
az storage container create --account-name <acct> --name snapshots --auth-mode login

# Container-scoped SAS, write-only, valid 8 hours
az storage container generate-sas \
  --account-name <acct> --name snapshots \
  --permissions acw --expiry $(date -u -d '8 hours' '+%Y-%m-%dT%H:%MZ') \
  --https-only --auth-mode login --as-user -o tsv
```

That is a **user-delegation SAS** — signed with your Entra ID identity, so it needs
**Storage Blob Data Contributor** (or Storage Blob Delegator) on the account, is revocable, and
may not outlive 7 days. If you only have management-plane access, sign it with the **account
key** instead by dropping `--auth-mode login --as-user`; the CLI then looks the key up for you:

```bash
az storage container generate-sas \
  --account-name <acct> --name snapshots \
  --permissions acw --expiry $(date -u -d '8 hours' '+%Y-%m-%dT%H:%MZ') \
  --https-only -o tsv

# ...or pass a key you already hold, without touching listKeys
az storage container generate-sas \
  --account-name <acct> --name snapshots --account-key "$KEY" \
  --permissions acw --expiry $(date -u -d '8 hours' '+%Y-%m-%dT%H:%MZ') \
  --https-only -o tsv
```

Then either pass `--sas-url "https://<acct>.blob.core.windows.net/snapshots?<SAS>"` or set
the environment variable `AZSNAP_SAS_URL` (the SAS is a secret — do not commit or log it).
To paste an existing SAS without leaving it in your shell history:

```bash
read -rsp 'SAS token: ' T; export AZSNAP_SAS_URL="https://<acct>.blob.core.windows.net/snapshots?${T#\?}"; unset T
```

Prefer RBAC over a SAS? The tool also works unattended with a managed identity that has the
**Storage Blob Data Contributor** role — see the ACI example below (in that case you would
extend the uploader to use the identity; the built-in uploader uses SAS).

---

## Output

**One gzipped file per table.** As soon as the collector for a table finishes, that table is
gzipped, uploaded and deleted locally, so nothing has to be reassembled and local disk never
holds the whole snapshot:

```
<container>/<tenantId>/<timestamp>/
    tables/resources.ndjson.gz
    tables/resource_detail.ndjson.gz
    tables/role_assignments.ndjson.gz
    ...
    manifest.json
<container>/latest-manifest.json          # unless --no-latest
```

Read a table back with `gzip -dc tables/<category>.ndjson.gz`.

This matters most on an ephemeral, small-disk host: Cloud Shell's `$HOME` lives only in the
container and is gone when the session is recycled, and a `clouddrive` file share is 5 GB. So:

- **Local disk stays flat** — finished tables are gone, only the ones still being collected
  sit on disk.
- **Everything collected so far is already durable.** If the session is recycled mid-run, the
  tables uploaded up to that point are intact in the container.
- **Producers are throttled to upload speed**, which is what you want when disk is the limit.
- If an upload fails the file is kept on disk (and recorded as an error) rather than dropped.

`manifest.json` records the run id, tenant, subscriptions in scope, options, per-table record
**counts**, files written per table, and any **warnings/errors** (per-item failures never abort
the run).

`--split-mb` is only a **safety valve**: a single table that grows past it (default 512 MB of
NDJSON) is split into `<category>.002.ndjson.gz`, `.003` … so an unusually large table cannot
fill the disk mid-collection; the pieces concatenate in order. Set `--split-mb 0` to never split.

Each run uploads under its own `<timestamp>` prefix, so a `--resume` continuation never
overwrites what an earlier run already uploaded — its files complement them. The ids needed to
skip already-collected work are kept in a compact local sidecar, so resume still works after
the tables themselves have been uploaded and deleted.

### One ZIP instead (`--zip`)

`--zip` keeps everything on local disk and uploads a single
`azsnapshot-<tenantId>-<UTC timestamp>.zip` (one `<category>.ndjson` per collection plus
`manifest.json`) to `<container>/<tenantId>/<timestamp>/`, refreshing a `latest.zip` pointer
unless `--no-latest`. It needs room for the entire snapshot, so use it only where disk is not a
constraint. `--dry-run` always produces this layout.

Before any extraction begins, the tool runs a **storage preflight**: it writes and deletes a
tiny probe blob to confirm the SAS destination is reachable and writable. If it isn't, the run
aborts immediately (exit code 4) with a clear message — so a long extraction never completes
only to fail at the upload step. (`--dry-run` skips the preflight.)

---

## Azure Cloud Shell & long runs

Cloud Shell has a **~20-minute idle timeout** and then **recycles the container**, so
`nohup`/background jobs do not survive. For large tenants:

1. **Every finished table is already uploaded** (see [Output](#output)), so a recycled
   container never costs you the tables collected before it died — only the ones still in
   progress.

2. **Use `--resume` (most reliable).** Output is written to disk immediately as NDJSON, so a
   killed run can be continued. With `--resume` the tool automatically keeps its working
   directory in a persistent location (`~/clouddrive` when present, otherwise your home
   directory), so you can pipe the script straight from GitHub — no download, no `--work-dir`,
   and no `--sas-url` when `AZSNAP_SAS_URL` is set:

   ```bash
   # One line — re-run the exact same line to resume. Reads the SAS from AZSNAP_SAS_URL.
   curl -fsSL https://raw.githubusercontent.com/Networkdog/azsnapshot/main/azsnapshot.py | python3 - --resume
   ```

   Re-run the exact same one-liner if the session drops — it skips already-collected resource
   details and diagnostics and finishes the rest. On a no-storage Cloud Shell nothing persists
   after the session ends, so resume only helps while the session is alive; for guaranteed
   durability run it unattended (see below), or make the run fit the window with `--subscription`
   / `--max-resource-detail`.

2. **Scope and speed up** so a run fits in the window: `--subscription <id>` (repeatable) or
   `--management-group <id>`, raise `--concurrency`, cap Stage 2 with `--max-resource-detail`,
   and disable the heaviest step with `--no-diagnostics`. Use `--resource-detail arg-only` to
   skip the exhaustive Stage 2 entirely for a fast inventory.

3. **Keep the session active** with `tmux` (available in Cloud Shell). On an interactive
   terminal the tool shows a live progress bar with a percentage for each phase; when output
   is piped or captured (Cloud Shell logs, ACI) it instead prints a status line with the
   percentage every ~60s. Use `--quiet` to suppress it entirely.

4. **For big or recurring snapshots, run it unattended** and skip Cloud Shell altogether —
   see below.

---

## Unattended (Azure Container Instances) with a managed identity

Package the single file and schedule it. A minimal image:

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY azsnapshot.py requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
ENTRYPOINT ["python", "azsnapshot.py"]
```

```bash
# Build & push to your registry, then run with a user-assigned managed identity that has
# Reader (root MG) + Security Reader, and pass the SAS via a secure environment variable.
az container create \
  --resource-group <rg> --name azsnapshot \
  --image <registry>/azsnapshot:latest \
  --assign-identity <userAssignedIdentityResourceId> \
  --restart-policy Never \
  --secure-environment-variables AZSNAP_SAS_URL="https://<acct>.blob.core.windows.net/snapshots?<SAS>" \
  --command-line "python azsnapshot.py --concurrency 24"
```

`DefaultAzureCredential` automatically picks up the container's managed identity — no
interactive login. The same image works in Azure Automation, Container Apps Jobs, or a
scheduled pipeline.

---

## Scale (large / enterprise tenants)

Enterprise tenants routinely have hundreds of thousands of resources. The tool is built for
that:

- **Flat memory**: Resource Graph results are paged (1000 rows/page via `$skipToken`) and
  streamed to disk; the Stage 2 worklist lives in a temp file, not memory, and per-resource
  work is fanned out with a bounded number of in-flight batches.
- **ARG quota protection**: `--arg-concurrency` (default 4) caps concurrent Resource Graph
  requests, and the tool honors ARG quota headers and retries on throttling.
- **Bounded Stage 2**: a full per-resource GET across hundreds of thousands of resources is
  heavy — use `--max-resource-detail N` to cap it, `--resource-detail arg-only` to skip it, or
  `--subscription` / `--management-group` to scope the run. `--resume` continues where a
  killed run left off (Stage 2 items already collected are skipped).
- **Completeness**: if Resource Graph ever reports `resultTruncated`, the tool warns you to
  scope the run so nothing is silently dropped.

---

## Options

Run `python3 azsnapshot.py --help` for the full list. Frequently used:

| Option | Purpose |
| --- | --- |
| `--sas-url` / `AZSNAP_SAS_URL` | Container SAS URL to upload to (required unless `--dry-run`) |
| `--zip` | Build one ZIP at the end instead of uploading each table as it finishes (needs disk for the whole snapshot) |
| `--split-mb` | Safety valve: split a single table larger than this many MB (default 512; 0 = never; ignored with `--zip`) |
| `--dry-run` | Build the ZIP locally, do not upload |
| `--subscription` | Limit to specific subscription IDs (repeatable) |
| `--management-group` | Scope Resource Graph to a management group |
| `--resource-detail full\|arg-only` | Exhaustive Stage 2 (default) vs fast inventory |
| `--concurrency` | Parallel worker threads (default 16) |
| `--batch-size` | ARM/Graph `$batch` size (default 20) |
| `--arg-concurrency` | Max concurrent Resource Graph requests (default 4; protects the ARG quota) |
| `--max-resource-detail` | Cap Stage 2 per-resource GETs (0 = unlimited); useful for very large tenants |
| `--work-dir` + `--resume` | Stable working dir + continue a prior run |
| `--no-entra-tenant` | Skip the default Entra ID tenant configuration collection (no personal data) |
| `--include-entra` / `--no-group-members` | Also collect Entra ID directory principals — users, groups, PIM (off by default) / skip group membership expansion |
| `--no-defender-settings` | Skip Microsoft Defender for Cloud settings (plans, auto-provisioning, workspace) |
| `--no-diagnostics` / `--no-children` | Skip diagnostic settings / child sub-resources |
| `--include-keyvault-metadata` | Add Key Vault object metadata (names/expiry, no values) |
| `--cloud` | `AzureCloud` (default), `AzureUSGovernment`, `AzureChinaCloud` |
| `--no-auto-install` | Do not auto-install dependencies |

---

## Security notes

- No secrets are stored in code; tokens come from `azure-identity`. The SAS is read from an
  argument or environment variable and is never logged.
- The tool is **GET-only** and never lists key/secret material; secret-bearing fields are
  redacted (`[REDACTED]`).
- A snapshot is a complete map of your infrastructure and identity — treat it as sensitive.
  Store it in a **private** storage account (no public blob access), scope the SAS tightly,
  and consider enabling blob versioning/immutability.
