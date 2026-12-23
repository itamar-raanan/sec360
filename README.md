# SEC360

SEC360 is a self-hosted security visibility, posture-management, and audit platform. It combines identity, endpoint, security-agent, activity, vulnerability, DLP, Linux CIS, proxy-policy, and network-topology data in one analyst interface. The platform correlates records from multiple systems, evaluates endpoint compliance, calculates risk, preserves audit evidence, records security-relevant changes, and can forward audit and change events to a SIEM.

This document describes the current implementation: its components, features, integrations, security controls, deployment model, configuration, and operational workflows.

## Contents

- [System architecture](#system-architecture)
- [Components](#components)
- [Features](#features)
- [Integrations](#integrations)
- [Data collection and processing](#data-collection-and-processing)
- [Authentication and authorization](#authentication-and-authorization)
- [Personal read-only API keys](docs/PERSONAL_API_KEYS.md)
- [MCP server](mcp-server/README.md)
- [Change logging, auditing, and SIEM](#change-logging-auditing-and-siem)
- [Deployment](#deployment)
- [Initial configuration](#initial-configuration)
- [Environment configuration](#environment-configuration)
- [Operations](#operations)
- [Development](#development)
- [API overview](#api-overview)
- [Repository structure](#repository-structure)
- [Important behavior and limitations](#important-behavior-and-limitations)

## System architecture

```mermaid
flowchart LR
    Browser["Analyst browser"] --> Nginx["Nginx<br/>TLS + React SPA + /api proxy"]
    Nginx --> API["FastAPI backend"]
    API --> Redis[("Redis<br/>login throttling")]

    Integrations["Identity, endpoint, DLP,<br/>Puppet and cloud APIs"] <--> Jobs["Scheduled and manual<br/>integration collectors"]
    API -->|"test / sync now"| Jobs

    NetworkSources["WLC, FortiGate,<br/>MikroTik"] --> EdgeCollector["On-prem Network Map collector<br/>durable SQLite queue"]
    EdgeCollector -->|"token-authenticated snapshots"| API

    LinuxHosts["Debian CIS audit hosts"] -->|"JSON + ingest token"| API
    AnalystUpload["Analyst JSON upload"] --> API

    ManagementCenter["Symantec Management Center"] <--> ProxySync["Policy revision collector<br/>and diff engine"]
    API -->|"configure / sync now"| ProxySync

    API <--> DB[("PostgreSQL<br/>inventory + evidence + configuration")]
    Jobs --> DB
    ProxySync --> DB
    DB --> Engines["Correlation, compliance,<br/>risk and change engines"]
    Engines --> DB
    DB --> Outbox["Durable SIEM outbox"]
    Outbox --> SIEM["HTTP(S) SIEM endpoint"]
```

SEC360 therefore supports four ingestion patterns: scheduled integration pulls, outbound pushes from the Network Map collector, manual or token-authenticated Linux audit uploads, and scheduled Symantec Management Center revision collection. External pushes and browser actions pass through the FastAPI authorization and validation layer; internal scheduled jobs use isolated backend service and database sessions.

The production deployment consists of five Docker Compose services:

| Component | Technology | Responsibility |
| --- | --- | --- |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, Nginx | Web interface, TLS termination, static assets, and `/api` reverse proxy |
| Backend | Python 3.12, FastAPI, async SQLAlchemy | API, authentication, integrations, business logic, schedulers, and background work |
| Database | PostgreSQL 16 | Application state, collected data, settings, encrypted credentials, logs, and job state |
| Rate-limit store | Redis 7.4 | Shared, persistent login-failure counters in production |
| Certificate initializer | Alpine Linux one-shot container | Seeds the persistent TLS certificate volume on first deployment |

Only Nginx publishes ports in production. PostgreSQL, Redis, and the backend remain on the internal Docker network.

## Components

### Web application

The single-page application provides role-aware navigation and feature-aware routes. Pages appear only when the signed-in user has the required role and, where applicable, the supporting integration is connected.

The frontend uses:

- React Query for server-state fetching and cache invalidation.
- Zustand for client-side application state.
- Recharts for dashboard visualizations and a pinned, vendored Three.js runtime for Network Map geometry.
- Tailwind CSS and Lucide icons for the interface.
- A shared API client using `/api` by default.

### Backend API

The FastAPI service owns:

- Authentication, sessions, MFA, invitations, SAML, and RADIUS.
- Integration configuration, connection testing, and synchronization.
- Endpoint and user inventory APIs.
- Correlation, compliance, and risk evaluation.
- Reports and scheduled email delivery.
- DLP policy search and DLP change tracking.
- Puppet Facts and SentinelOne application-vulnerability views.
- Linux CIS audit ingestion, endpoint association, token management, and evidence views.
- Symantec Management Center connection management, revision collection, and policy diffs.
- Optional Network Map collection, correlation, and topology APIs.
- Audit logs, change events, SIEM delivery, and system settings.

Interactive OpenAPI documentation is available at `/docs` on the backend service. In development it is reachable at `http://localhost:8000/docs`. The production Nginx configuration exposes the application API under `/api` but does not publish the backend's `/docs` route.

### PostgreSQL data store

PostgreSQL stores the canonical inventory and operational state, including:

- Users, authentication users, sessions, invitations, and personal read-only API keys.
- Endpoints, agents, source identifiers, and correlated ownership.
- Compliance results, compliance exclusions, and risk scores.
- Activity events and retained raw activity data.
- Integration definitions and encrypted credentials.
- DLP search and policy-tracking state.
- Puppet nodes, facts, favorites, and saved views.
- Application vulnerabilities.
- Linux CIS reports, full control evidence, and revocable machine-ingest tokens.
- Proxy Audit connection state, policy/shared-object revisions, and generated diffs.
- Network Map collectors, source snapshots, floors, infrastructure placement, collection runs, and retained observations.
- Reports, system settings, analyst notes, audit logs, change events, and SIEM deliveries.

Database tables are created on application startup, and startup code applies idempotent compatibility patches required by the current release. Back up PostgreSQL before upgrading an existing installation.

### Collection scheduler

APScheduler runs inside the backend. A normal collection cycle is deliberately ordered to prevent concurrent collectors from overwriting correlated endpoint state:

1. JumpCloud, Active Directory, Puppet, SentinelOne, and Symantec DLP run sequentially.
2. Google Workspace and ADFS run in parallel.
3. Correlation runs, followed by compliance evaluation and risk calculation.

Proxy Audit runs as a separate single-instance scheduled job at the same configurable interval. It only performs work when the feature is enabled and a Management Center connection is configured. Other scheduled jobs handle report delivery, data retention, and SIEM retries. The default collection interval is 15 minutes and is configurable.

Network Map device collection runs in the separate on-premises `collector/` service. The collector reaches private sources locally and pushes complete snapshots outbound to SEC360. The backend does not need routes or credentials for WLC, FortiGate, or MikroTik devices.

### Correlation engine

The correlation engine builds a canonical inventory from overlapping source records. It normalizes hostnames, usernames, serial numbers, and identifiers, and matches records using source IDs, serial numbers, normalized hostnames, and user relationships. Obvious placeholder or invalid serial values are ignored.

JumpCloud records normally act as the canonical base when present, while agents and details from other sources are attached to the same endpoint. Active Directory CSV imports can also associate directory computers and users with existing records.

### Compliance engine

Compliance requirements are derived from products that are enabled and successfully connected. A product that is not in the active product scope is not treated as missing.

Supported checks include:

- SentinelOne installed and at or above the configured minimum version.
- Symantec DLP installed and at or above the configured minimum version.
- WSS installed and at or above the configured minimum version.
- Generic required-agent presence.
- SentinelOne disk-encryption and device-control status when those fields are available.

An endpoint is `compliant` when all applicable checks pass, `non_compliant` when none pass, and `partial` when only some pass. An empty minimum-version setting disables that version check. Versions that cannot be parsed are not automatically penalized.

Analysts can exclude an entire endpoint or an individual agent from compliance. An exclusion requires a reason, affects compliance and risk, and is recorded in both the audit and change logs.

### Risk engine

Risk scores range from 0 to 100:

| Level | Score |
| --- | ---: |
| Low | 0–25 |
| Medium | >25–50 |
| High | >50–75 |
| Critical | >75–100 |

User risk signals are:

| Signal | Score contribution |
| --- | ---: |
| Impossible travel | +30 |
| More than three countries with more than five login events | +20 |
| Associated non-compliant device | +25 |
| MFA not enabled | +15 |
| Inactive for more than 30 days | +10 |

Endpoint risk weights are configurable in System Settings. Their defaults are:

| Signal | Default contribution |
| --- | ---: |
| SentinelOne missing | +30 |
| SentinelOne outdated | +20 |
| DLP missing | +25 |
| DLP outdated | +15 |
| WSS missing | +15 |
| WSS outdated | +10 |
| No associated user | +10 |

An endpoint with no compliance data receives an additional risk contribution. Scores are capped at 100. Authorized users can also set an endpoint risk override.

### Background and retention services

The backend also runs these recurring tasks:

- Scheduled-report scan every 30 minutes.
- SIEM outbox delivery every minute.
- Google activity and raw-data retention cleanup.
- Audit-log and delivered-SIEM-record cleanup.

Current defaults retain Google activity/raw records for 7 days, audit logs for 90 days, and successfully delivered SIEM queue records for 30 days.

## Features

### Feature availability and navigation

SEC360 exposes capabilities only when their prerequisites are available:

- Integration-backed pages appear after the required product is connected. DLP Search requires Symantec DLP, Puppet Facts requires Puppet, and Application Vulnerabilities requires a compatible SentinelOne cloud connection.
- Activity appears when Google Workspace, ADFS, or Active Directory is connected.
- Administrator-controlled workspaces—Network Map, Linux Audit, and Proxy Audit—are enabled under **Settings → Features**.
- Disabling an optional workspace hides its navigation and blocks its feature APIs without deleting retained data.
- Backend role checks and feature checks remain authoritative even when a route is hidden in the browser.

Navigation is organized into Overview, Monitor, Security Posture, Audit & Policy, Infrastructure, and Manage groups so new workspaces do not flatten into one long menu.

| Workspace | Availability | Minimum role |
| --- | --- | --- |
| Dashboard, Endpoints, Users, Compliance | Always available after sign-in | Viewer |
| Activity | Google Workspace, ADFS, or Active Directory connected | Viewer |
| Application Vulnerabilities | Compatible SentinelOne cloud integration connected | Viewer |
| DLP Search | Symantec DLP connected | Analyst |
| Puppet Facts | Puppet connected | Analyst |
| Linux Audit | Enabled under Settings → Features | Viewer for evidence; Analyst for manual upload; Admin for tokens |
| Proxy Audit | Enabled under Settings → Features | Viewer for history; Admin for connection and sync |
| Network Map | Enabled under Settings → Features | Viewer for Visual/Table; Admin for Config |
| Reports | Always available after sign-in | Analyst |
| Integrations, Security, Settings | Always available after sign-in | Admin |

### Dashboard

The dashboard presents the current security posture at a glance:

- User and endpoint counts.
- Compliance distribution.
- Risk distribution and high-risk entities.
- Security-agent and product coverage.
- Recent suspicious activity.
- Drill-down links into the underlying inventory.

### Endpoints

The Endpoints page is the primary device inventory. It shows:

- Hostname, operating system, IP address, assigned user, source, and last-seen data.
- Installed security products and agent versions.
- Compliance status and risk score.
- Analyst notes and endpoint detail.
- Product-presence filters such as “Has DLP” and “Missing DLP”.
- Bulk actions and lifecycle/cleanup controls.

Product filters are created from the currently connected product scope. For example, SentinelOne filters appear only when SentinelOne is enabled and connected.

SEC360 does **not** hide endpoints based on a 60-day or other last-seen window. All active inventory records remain visible so analysts can identify old devices and clean them from their source systems. Records intentionally retired from SEC360 are excluded from the current inventory.

#### Puppet / SentinelOne reporting health

Endpoint cards compare SentinelOne's source-reported last-active time with the latest Puppet report, catalog, or facts timestamp. Inventory import time is kept separate and never substitutes for a missing agent reporting timestamp. WSS application-inventory scan time is not treated as endpoint communication.

The default warning threshold is a difference of **more than 24 hours**, adjustable from 1–720 hours under **Settings → Platform → Endpoint monitoring**. The Change Log's Agents category shows the lagging product, both source timestamps, the gap, and recovery when the times return within the threshold. It also records Puppet or SentinelOne missing from collected inventory, reappearance, and unavailable/restored reporting timestamps.

Checks apply to active endpoints and enabled integrations that have synchronized and are currently connected. Disabled, never-synchronized, or failed integrations are not interpreted as missing agents, and an unavailable comparison does not close an existing warning. Repeated observations do not create duplicate warnings; a reversal of the lagging product is logged as a new warning. Missing from inventory does not prove that an agent was uninstalled or is offline. These checks do not change compliance or risk calculations.

After upgrading, synchronize Puppet and SentinelOne once to refresh their source timestamps. Existing issues are recorded once on the first evaluable observation. Events use the existing SIEM delivery queue when forwarding is enabled.

### Users

The Users page provides:

- Identity details, department, manager, employment status, and MFA state.
- Risk score and risk indicators.
- Associated endpoints.
- Login and activity timeline.
- Correlated identities from connected directories.
- Filters for department, employment status, and risk.

User detail views expose the source-to-canonical identity mapping used by correlation.

### Compliance

The Compliance page and endpoint product filters use the same current endpoint inventory and active-product scope. The page includes:

- Overall compliance summary and distribution.
- Per-endpoint and per-agent checks.
- Filters for status, issue, agent, operating system, scope, and search text.
- Worst-offender analysis.
- Endpoint-level and agent-level exclusions with reasons.
- On-demand re-evaluation.

Compliance counts should therefore represent the same active inventory shown on Endpoints; the views differ only when an explicit page filter or compliance exclusion changes the selected population.

### Activity

Activity is available when Google Workspace, ADFS, or Active Directory supplies relevant data. It provides:

- Login and security activity timelines.
- Event-type, date, user, and suspicious-event filtering.
- Suspicious activity highlighting.
- Impossible-travel and related behavioral signals used by risk scoring.

### Application vulnerabilities

When a SentinelOne **cloud** integration supports application inventory, analysts can review:

- Vulnerability, application, and affected-endpoint totals.
- Severity, status, mitigation, exploit-evidence, and operating-system filters.
- CVE and affected-application detail.
- Raw source detail for investigation.
- CSV export with spreadsheet-formula injection protection.

SentinelOne on-premises deployments do not expose this feature because the required cloud application-vulnerability API is unavailable.

### Puppet Facts

When Puppet is connected, analysts can explore PuppetDB data:

- Node and fact summaries.
- Fact-name, certname, environment, report-status, and value-type filters.
- Full-text fact-value search.
- Per-user favorites.
- Saved and default views.
- Sorting, pagination, and CSV export.

### Linux Audit

Linux Audit is an optional workspace for Debian 13 CIS audit evidence. After an administrator enables it under **Settings → Features**, SEC360 provides:

- A searchable report inventory with server, FQDN, IP address, operating system, kernel, architecture, virtualization, benchmark, profile, and audit timestamp.
- Pass, fail, review, excluded, and error totals with a calculated pass rate.
- A full per-control evidence viewer with status and text filtering.
- Manual JSON upload by analysts, including an optional IP override for reports that do not contain an address.
- Automated `application/json` ingestion using named, revocable bearer tokens created by an administrator.
- Duplicate detection by SHA-256 content hash and validation limits of 15 MB and 5,000 controls per report.
- Association to an existing endpoint by normalized hostname/FQDN, IP address, retained machine-ID hash relationship, or known endpoint IP history.

Automated tokens are shown in full only when created. SEC360 stores their HMAC hashes, tracks last-use time and source IP, records automated ingestion in the Audit Log, and queues that event for SIEM delivery.

### Proxy Audit

Proxy Audit is an optional Symantec Management Center policy-audit workspace. Its connection is configured directly on the page rather than in the Integration Store. It provides:

- Page-local Management Center URL, username, password, timeout, and TLS-verification settings.
- Connection testing and immediate synchronization.
- Scheduled synchronization at the normal collection interval.
- Revision history for policies and shared objects, including author, date, version, and comment.
- Search and filtering by object type and author.
- Line-level unified diffs with addition/deletion counts and a concise change summary.
- Idempotent imports keyed by policy UUID and revision number.

Credentials are encrypted at rest. Each synchronization reads the policy catalog, imports only previously unseen revisions, and uses the preceding revision as the comparison baseline. Initial revisions are labeled as such instead of being presented as a false change.

### Network Map

Network Map is an optional, administrator-controlled topology workspace. Enable it under **Settings → Features**. Its workspace is divided into **Visual**, **Table**, and **Config**. Visual presents the building/floor experience, Table provides the operational endpoint and attachment inventory, and Config enrolls collectors and places discovered infrastructure.

Network sources are collected by the separate on-premises Docker service in `collector/`, not by the SEC360 backend and not through the Integration Store:

- Cisco WLC over SSH for access points, wireless clients, WLAN IDs, and SSIDs.
- FortiGate over HTTPS for DHCP lease enrichment.
- MikroTik SwOS over HTTP Digest for switch host tables, ports, and VLANs.

Device credentials stay only on the collector host in its environment and local YAML file. SEC360 stores a hashed, revocable collector token; the clear token is displayed only on enrollment or rotation. The collector writes each complete snapshot to a durable SQLite queue before transmission. SEC360 accepts duplicate snapshot IDs idempotently and rejects stale source sequences. A failed or malformed collection leaves the previous source snapshot intact and exposes source health and queue depth in Config.

The workspace models a 31-storey tower. Administrators select the floors their organization occupies, give each managed floor a business name, assign discovered access points and switches, save stable X/Z placement, and may override the served floor and role of individual switch ports. The cinematic view keeps the supplied tower and city artwork visible, moves the tower aside when a floor is selected, and expands that floor into a detailed angled architectural view. It also provides dashed Wi-Fi links, solid Ethernet links, endpoint/equipment selection, search, and an accessible list fallback when WebGL is unavailable.

The expanded floor is a Blender-authored asset rather than browser-generated placeholder geometry. Its editable source and visual review render live in `frontend/assets/network-map/`; the optimized runtime GLB lives in `frontend/public/assets/network-map/`. To rebuild it, use a Blender-supported Python runtime (for example Python 3.13 with `pip install bpy==5.2.2`) and run `npm run generate:network-floor` from `frontend/`. The generator renders the review image, preserves the editable `.blend`, bakes transforms, and consolidates the exported model by material for the lightweight browser loader.

Endpoint identity is resolved only by normalized MAC addresses found in existing Puppet facts. Hostname and IP address may enrich a matched record, but never create the match. Multiple Puppet matches remain explicitly ambiguous; no Puppet match is labeled **No current Puppet match** rather than incorrectly classifying the device as unmanaged. Wireless attachment takes precedence over a simultaneous wired observation unless that switch port is explicitly configured as an endpoint-facing port.

### DLP user policy search

The DLP policy search connects to the configured Symantec DLP Enforce Oracle database and searches policy conditions for user-related exclusions and patterns such as users, email addresses, domains, IP addresses, and personal-email rules. Agent collection supports the integration's configured database mode, but the live User Policy Search specifically requires Oracle credentials.

Searches also refresh the DLP policy snapshot used by the change tracker. On the first observation SEC360 creates a baseline; subsequent observations record patterns that were added, removed, or changed.

### Reports

Analysts can preview and export these report types:

- Compliance.
- Risk.
- Users.
- Endpoints.
- Activity.

Exports are CSV with Excel-compatible UTF-8 encoding and a maximum of 10,000 rows. Reports may be scheduled daily, weekly, or monthly and emailed to one or more recipients. SMTP must be configured for email delivery.

### Notes and global search

Authorized users can attach notes to supported records. Global search allows fast navigation across indexed entities without opening each feature page individually.

### Integration Store

Administrators use the Integration Store to:

- View supported integrations and their connection state.
- Save or replace credentials.
- Enable or disable an integration.
- Test connectivity.
- Run an immediate synchronization.
- Review the latest synchronization status and error.
- Create and remove supported custom integration definitions.

### Security

The administrator-only Security page contains:

- **Change Log** — selected operational changes with before/after differences.
- **Audit Log** — security and administrative actions with actor and request context.
- **SIEM** — destination, format, authentication, TLS verification, test, and delivery controls.

### Settings

Settings includes:

- Login-user provisioning, invitations, roles, account state, and MFA reset.
- Current-account password and TOTP MFA management.
- Required endpoint product tags.
- Minimum SentinelOne, DLP, and WSS versions.
- Endpoint risk weights.
- Global MFA enforcement.
- SAML and RADIUS configuration, including RADIUS connection testing.
- TLS certificate replacement.
- A dedicated **Features** tab for enabling Network Map, Linux Audit, and Proxy Audit without deleting retained data, including a direct link to Network Map collector and floor configuration.
- System settings that immediately trigger derived compliance/risk recalculation where necessary.

## Integrations

### Inventory and identity integrations

| Integration | Main data | Notes |
| --- | --- | --- |
| JumpCloud | Users, managed endpoints, MFA | Normally supplies canonical user and endpoint records |
| Active Directory | LDAP users, computers, and departments | Supports LDAPS and a manual CSV import workflow |
| Google Workspace | Users and login/OAuth activity | Requires an appropriately delegated service account |
| ADFS | Federation metadata and service availability | Also enables activity visibility when events are available |
| Puppet | Nodes, operating-system inventory, report state, and facts | Enables the Puppet Facts workspace |
| SentinelOne | Endpoints, agents, threats, and application vulnerabilities | Cloud and on-premises modes have different capabilities |
| Symantec DLP | DLP agents, WSS/product evidence, exclusions, and policy search | Connects to the Enforce database |

HiBob and CloudSOC are retired integrations and are not presented as active catalog choices.

Cisco WLC, FortiGate, and MikroTik SwOS are Network Map sources, not Integration Store products. Enroll the middle server from **Network Map → Config**, then configure device credentials in `collector/config.yml` on that server. Puppet remains the existing source of managed-endpoint identity used by Network Map correlation; the feature does not create a second Puppet connector.

Symantec Management Center is also not an Integration Store product. Enable **Proxy Audit** under Settings, then configure its dedicated connection on the Proxy Audit page. Linux audit hosts use report-upload tokens rather than Integration Store credentials.

## Data collection and processing

### Integration lifecycle

An integration normally moves through this workflow:

1. An administrator enters credentials.
2. SEC360 encrypts the secret fields before storing them.
3. The administrator runs **Test**.
4. The integration is enabled.
5. A manual or scheduled sync collects source records.
6. Correlation merges overlapping users/endpoints.
7. Compliance and risk are recalculated.
8. Relevant state transitions are written to the Change Log and queued for SIEM delivery.

A transient health-check or synchronization error does not immediately remove that integration's product from compliance scope. This prevents temporary source failures from making every endpoint appear to be missing a product.

### Endpoint lifecycle

Last-seen age does not remove an endpoint from inventory. An endpoint remains current while it is active and its lifecycle state is `active`. This is intentional: stale source records remain visible until an analyst cleans them in the upstream system or deliberately retires them in SEC360.

### Network Map lifecycle

Network Map configuration, collection, and visualization are separate stages:

1. An administrator enables Network Map and creates a collector in Config.
2. The one-time collector token and device credentials are installed on the middle server.
3. The Docker collector fetches each local source, queues a complete snapshot, and pushes it outbound to SEC360.
4. Infrastructure is discovered into an explicit unassigned state until an administrator places it on a floor.
5. Current wireless and wired observations are correlated to existing Puppet-managed endpoints by normalized MAC address.
6. FortiGate leases enrich those observations with current IP and hostname data by the same MAC.
7. Complete snapshots retire only earlier observations from the same connection; failures retain the last useful topology.

### Audit-ingestion lifecycles

Linux Audit has two supported paths:

1. An analyst uploads a generated JSON report in the workspace, or an administrator creates a named ingest token for automation.
2. An audit host sends the JSON document to `/api/linux-audits/ingest` with the bearer token and optional `X-Report-Filename` header.
3. SEC360 validates the schema and limits, rejects malformed addresses and unsupported values, detects exact duplicates, and attempts to associate the report with an existing endpoint.
4. The source-faithful report and normalized searchable metadata are retained for inventory and evidence review.

Proxy Audit follows a pull model:

1. An administrator enables the feature and saves/tests the Management Center connection on the page.
2. A manual request or the scheduler starts an isolated, single-instance synchronization.
3. SEC360 enumerates policies and shared objects, reads their revision histories, and downloads content only where required to build missing revisions.
4. New revisions and bounded unified diffs are stored; existing policy/revision pairs are not imported again.

### Credentials

Integration credentials are encrypted at rest with Fernet using `CREDENTIALS_ENCRYPTION_KEY`. Secret values are treated as write-only by the API and are not sent back to the browser after storage.

Do not change `CREDENTIALS_ENCRYPTION_KEY` on an existing installation without first migrating the encrypted values. Changing it makes previously stored credentials unreadable.

## Authentication and authorization

### Login methods

SEC360 supports three login-user types:

- **Local** — email and password stored by SEC360.
- **RADIUS** — the normal sign-in form validates the user against the configured RADIUS server. RADIUS users do not require invitations.
- **SSO** — SAML authentication through the configured identity provider, with optional SEC360 TOTP enforcement after SSO.

Administrators can provision the user type and role from Settings. Invitation acceptance is used for invited local users, not RADIUS users.

### Roles

Permissions are hierarchical:

| Role | Access |
| --- | --- |
| Viewer | Dashboards and read-only inventory/detail features |
| Analyst | Viewer permissions plus investigations, reports, compliance actions, DLP search, Puppet Facts, and related analyst workflows |
| Admin | Full access, including integrations, Security, system configuration, authentication, and user administration |

Backend authorization is enforced independently of whether a page is visible in the frontend.

### Sessions and cookies

- Access tokens are issued in the `sec360_token` cookie.
- Refresh tokens use a separate cookie scoped to `/api/auth/refresh`.
- Sessions are persisted in the database and can be revoked on logout.
- Bearer authentication is supported for API clients; when both are supplied, the application cookie takes precedence.
- Production cookies must be secure and are intended for HTTPS.

### Personal read-only API keys

Every active user can create personal API keys under **Settings → My Account**. A key inherits the owner's current role, so a viewer key cannot call administrator-only endpoints. Keys support only `GET`, `HEAD`, and `OPTIONS`; authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests are rejected regardless of the owner's role.

The raw key is displayed once. SEC360 stores an HMAC-SHA256 digest, the public prefix, optional expiration, revocation state, and last-used time. Key creation and revocation are written to the audit log and SIEM outbox. If the owner is disabled or the key expires or is revoked, access stops immediately.

```bash
curl -H "Authorization: Bearer sec360_PUBLICID_SECRET" \
  "https://sec360.example.com/api/endpoints?limit=100"
```

Use an interactive browser session to create, list, or revoke keys; an API key cannot manage API keys or initiate MFA setup.

See the [personal API key guide](docs/PERSONAL_API_KEYS.md) for the complete capability matrix, authentication examples, pagination and export patterns, authorization behavior, security guidance, error reference, and troubleshooting steps.

### Security controls

- Password hashing and forced bootstrap-password replacement.
- Optional or globally enforced TOTP MFA.
- Persistent login throttling: 10 failures in 15 minutes by default.
- Redis-backed, fail-closed throttling in the production Compose deployment.
- Encrypted integration, RADIUS, and SIEM credentials.
- Server-side role checks on protected endpoints.
- SAML audience/signature/configuration validation.
- Outbound-target validation to reduce SSRF risk.
- CSV formula-injection protection in security exports.
- TLS 1.2/1.3 and security headers at Nginx.
- A 25 MB request-body limit at the reverse proxy.

## Change logging, auditing, and SIEM

### Change Log

The Change Log intentionally focuses on high-signal changes:

- Endpoint security product added.
- Endpoint security product missing after previously being present.
- Puppet / SentinelOne reporting-time gaps above the configured threshold and their recovery.
- Puppet / SentinelOne missing-inventory and reporting-timestamp availability changes.
- User enabled.
- User disabled.
- DLP or related compliance exclusion added, changed, or removed.
- DLP policy pattern added, changed, or removed.

Each event shows the meaningful before/after difference rather than dumping the complete source object. DLP pattern changes contain the exact changed fields and values. The policy actor is included when the source database supplies `modified_by`.

SEC360 persists entity snapshots, so generic product observations establish a baseline rather than generating false change events. Puppet / SentinelOne health checks also report existing, verifiable issues once on their first observation; subsequent warnings and recoveries are transition-based.

### Audit Log

The Audit Log records administrative and security-relevant actions, including the actor, action, resource, request IP/context, result, and timestamp where applicable. Examples include login-related operations, user and settings changes, integration actions, compliance exclusions, and SIEM configuration tests.

### SIEM delivery

Audit and change events can be forwarded in ECS 8.11-compatible form to an HTTP or HTTPS receiver. Supported payload modes are:

- ECS JSON.
- Elastic Bulk API NDJSON.

Supported authentication modes are none, bearer token, API key, and basic authentication. TLS certificate verification can be controlled in the SIEM settings.

Delivery uses a durable PostgreSQL outbox and exponential retry. A temporary SIEM outage does not discard queued events. The administrator can send a test event from **Security → SIEM**.

SEC360 sends SIEM events over HTTP(S); it does **not** emit UDP/TCP syslog directly to port 514. If Elastic Agent listens only on syslog port 514, configure an HTTP input or an HTTP-to-syslog relay and point SEC360 at that HTTP endpoint.

## Deployment

### Requirements

- A Linux host with Docker Engine and the Docker Compose plugin.
- Git.
- Ports 80 and 443 available, or alternative values configured in `.env`.
- DNS and network access from the backend container to each configured integration.
- A server name and trusted TLS certificate for production use.

Recommended production sizing depends on inventory size and collector volume. The included Compose limits allocate up to 1 GiB each to PostgreSQL and the backend, 256 MiB to the frontend, and 128 MiB to Redis; larger installations should tune these values and monitor PostgreSQL growth.

### Guided production setup

From the repository root:

```bash
./setup.sh
```

The setup script prepares `.env`, generates missing secrets, prepares TLS material, builds the production images, starts the services, waits for health, and bootstraps the initial administrator when the authentication database is empty.

Open the configured `APP_URL` or `https://<server-address>`. On first login, the bootstrap administrator must replace the temporary password before normal application access.

### Manual production setup

```bash
cp .env.example .env
# Edit .env and replace every CHANGE_ME value.
docker compose -f docker-compose.prod.yml up -d --build
```

At minimum, set strong unique values for:

- `POSTGRES_PASSWORD`
- `JWT_SECRET`
- `BOOTSTRAP_ADMIN_PASSWORD`
- `CREDENTIALS_ENCRYPTION_KEY`
- `APP_URL`
- `CORS_ORIGINS`

Production startup rejects known-unsafe JWT secrets, insecure cookies, an invalid credentials-encryption key, or missing required Redis configuration.

### Development Compose deployment

```bash
cp .env.example .env
# Use development-safe local values and set ENVIRONMENT=development.
docker compose up --build
```

The development Compose file publishes:

- Application: `https://localhost` (ports 80 and 443).
- Backend and OpenAPI: `http://localhost:8000` and `http://localhost:8000/docs`.
- PostgreSQL: `localhost:5432`.

It mounts backend source code and runs Uvicorn with reload. It is not a production configuration.

## Initial configuration

After the first administrator login:

1. Replace the bootstrap password when prompted.
2. Enable TOTP MFA for the administrator; optionally enforce MFA globally.
3. Install a trusted certificate under Settings if the deployment started with a temporary certificate.
4. Configure SMTP if invitations or scheduled reports will be used.
5. Open Integration Store, enter one source's credentials, run its connection test, enable it, and sync it.
6. Configure minimum product versions, required product tags, and risk weights.
7. Provision local, RADIUS, or SSO users and assign least-privilege roles.
8. Configure and test the SIEM destination on the Security page.
9. Validate the resulting endpoint, user, compliance, and risk populations before enabling operational alerts.

## Environment configuration

The complete template is [`.env.example`](.env.example). Important variables are summarized below.

### Application and security

| Variable | Purpose | Default/example |
| --- | --- | --- |
| `ENVIRONMENT` | Enables production validation and behavior | `production` |
| `DEBUG` | Backend debug behavior | `false` |
| `APP_URL` | Canonical browser origin for invitations and SAML redirects | `https://sec360.company.com` |
| `CORS_ORIGINS` | JSON list of permitted browser origins | `[...]` |
| `JWT_SECRET` | Signs access and refresh tokens | Required; generate a random 32-byte or larger secret |
| `JWT_EXPIRE_MINUTES` | Access-token lifetime | `480` |
| `JWT_REFRESH_EXPIRE_HOURS` | Refresh-token lifetime | `168` |
| `COOKIE_SECURE` | Restricts auth cookies to HTTPS | `true` in production |
| `CREDENTIALS_ENCRYPTION_KEY` | Fernet key for stored secrets | Required and stable for the life of the installation |

### Database and administrator

| Variable | Purpose |
| --- | --- |
| `POSTGRES_DB` | PostgreSQL database name |
| `POSTGRES_USER` | PostgreSQL application user |
| `POSTGRES_PASSWORD` | PostgreSQL password |
| `BOOTSTRAP_ADMIN_EMAIL` | Initial administrator created only when no auth users exist |
| `BOOTSTRAP_ADMIN_PASSWORD` | Temporary initial password; must be at least 12 characters and changed after login |

Changing bootstrap values does not reset an existing administrator. They are only consulted when the authentication-user table is empty.

### Network and scheduling

| Variable | Purpose | Default |
| --- | --- | --- |
| `HTTP_PORT` | Published HTTP port | `80` |
| `HTTPS_PORT` | Published HTTPS port | `443` |
| `HOST_DNS` | Optional DNS server for private on-premises zones | Empty; Docker-managed DNS |
| `COLLECTOR_INTERVAL_MINUTES` | Full integration collection interval | `15` |

Leave `HOST_DNS` empty for normal cloud integrations. Set it only when containers must resolve a private corporate hostname. The resolver must be reachable from Docker.

### Integration values

Most integration credentials should be entered in the UI, where they are encrypted in PostgreSQL. `.env.example` also exposes selected integration variables for initial or legacy configuration, including JumpCloud, SentinelOne, Symantec DLP, Puppet, Active Directory, Google Workspace, and SAML.

Values supplied through the environment take precedence where the corresponding collector supports an environment override.

## Operations

Run these commands from the repository root.

### Service status and health

```bash
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml exec backend \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').read().decode())"
```

The health response reports the application version plus database and scheduler state. Overall status is `ok` only when both checks pass.

### Logs

```bash
docker compose -f docker-compose.prod.yml logs --tail=200 backend
docker compose -f docker-compose.prod.yml logs --tail=200 frontend
docker compose -f docker-compose.prod.yml logs -f backend
```

Production Docker log rotation is configured for the backend and frontend. Application audit/change logs remain separate database records visible in the Security page.

### Manual integration checks

Use **Integration Store → Test** to validate network access and credentials without waiting for a scheduled collection. Use **Sync** to run that integration immediately.

For SentinelOne and Symantec DLP, **Sync Endpoint Inventory** refreshes agent inventory, endpoint mappings, Compliance, and risk. It skips SentinelOne's large vulnerability feed or DLP's policy-exclusion query. Use **Full Sync Including Vulnerabilities** or **Full Sync Including Policies** when those datasets also need an immediate refresh; scheduled collection continues to include them. API callers can request the fast path with `POST /api/integrations/symantec_dlp/sync?scope=inventory` or the equivalent SentinelOne URL. Omitting `scope` retains the full-sync behavior.

For slow DLP syncs, inspect the Oracle query, agent updates, and post-processing durations:

```bash
docker compose -f docker-compose.prod.yml logs --since=30m backend \
  | grep -E 'Integration sync|Symantec: (inventory query|synced|policy query)'
```

For Network Map sources, run `docker compose run --rm sec360-network-collector --once` in `collector/` and inspect its logs. Cisco WLC host-key verification is strict by default. FortiGate requires HTTPS. MikroTik SwOS may use HTTP Digest on a trusted management network because many SwOS deployments do not provide HTTPS; keep that traffic isolated and prefer HTTPS where the device supports it. Full collector deployment and troubleshooting instructions are in `collector/README.md`.

For container-level DNS troubleshooting:

```bash
docker compose -f docker-compose.prod.yml exec backend \
  getent hosts example.integration.host
```

If a private on-premises hostname needs corporate DNS, set `HOST_DNS` and recreate the backend container. Do not set a private resolver for cloud integrations unless that resolver can also resolve public DNS.

### Backup

Create a logical PostgreSQL backup before upgrades or major configuration changes:

```bash
docker compose -f docker-compose.prod.yml exec -T postgres \
  pg_dump -U sec360 -d sec360 -Fc > sec360-backup.dump
```

If `POSTGRES_USER` or `POSTGRES_DB` differs from the defaults, use the configured values. Store `.env`, the database backup, and the TLS certificate/key securely. The database contains encrypted secrets, but the encryption key in `.env` is required to use them.

### Upgrade

```bash
git pull --ff-only
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
```

Review release changes, back up PostgreSQL first, and verify `/health` and the critical integrations after the upgrade. Do not run `docker compose down -v` during a normal upgrade because `-v` deletes persistent database, Redis, and TLS volumes.

### TLS certificates

TLS terminates at Nginx. Certificates live in the persistent `tls_data` volume. An administrator can replace the certificate and private key from Settings; the frontend container watches for changes and reloads Nginx after the updated files are installed.

### SMTP

SMTP is required for actual delivery of invitations and scheduled reports. When SMTP is not configured, SEC360 records that delivery was skipped without logging the invitation token or message body. Configure the SMTP host, port, sender, credentials, TLS mode, and public `APP_URL` before testing those workflows.

## Development

### Backend

The supported container runtime is Python 3.12. For local development:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export DB_URL='postgresql+asyncpg://sec360:sec360pass@localhost:5432/sec360'
export JWT_SECRET='development-only-random-secret'
export CREDENTIALS_ENCRYPTION_KEY='a-valid-fernet-key'
uvicorn app.main:app --reload
```

The easiest way to provide PostgreSQL during backend development is to start the Compose `postgres` service.

### Frontend

The frontend development server listens on port 3000:

```bash
cd frontend
npm ci
SEC360_API_PROXY=http://localhost:8000 npm run dev
```

Open `http://localhost:3000`. Requests under `/api` are proxied to the configured backend. Alternatively, set `VITE_API_URL` when the browser should call a different API base directly.

### Tests and validation

```bash
cd backend
pytest -q

cd ../frontend
npm run lint
npm run build
```

Before submitting a change, run the focused backend tests for the affected feature plus the frontend lint/build checks when UI code changed.

## API overview

All application APIs are mounted under `/api` except the backend health endpoint.

| Prefix | Responsibility |
| --- | --- |
| `/api/auth` | Local/RADIUS/SAML login, refresh, logout, invitation acceptance, current user, and SSO MFA |
| `/api/endpoints` | Endpoint inventory, detail, agents, bulk operations, and risk overrides |
| `/api/users` | User inventory, detail, timelines, devices, anomalies, identity mapping, and correlation |
| `/api/compliance` | Dashboard, summary, endpoint results, exclusions, and evaluation |
| `/api/risk` | User, endpoint, and overall risk data |
| `/api/activity` | Activity events and suspicious activity |
| `/api/integrations` | Catalog, credentials, enable/test/sync, AD CSV import, and custom definitions |
| `/api/settings` | Users, account security, personal API keys, product/risk settings, SAML, RADIUS, TLS, audit, change events, and SIEM |
| `/api/reports` | Report preview, CSV export, schedules, toggles, and send-now actions |
| `/api/dlp-policy-search` | Live Symantec DLP policy search |
| `/api/application-vulnerabilities` | SentinelOne vulnerability summaries, facets, records, detail, and CSV |
| `/api/puppet-facts` | Puppet summaries, facts, favorites, saved views, and export |
| `/api/network-map` | Feature status, operational topology, connections, tests, collection, floors, infrastructure placement, and port overrides |
| `/api/linux-audits` | Feature status, report inventory/detail, manual upload, automated ingest, and ingest-token management |
| `/api/proxy-audit` | Feature status, Management Center connection/test/sync, revision summaries, filters, and diff detail |
| `/api/search` | Global application search |
| `/api/notes` | Analyst notes |
| `/health` | Direct backend database/scheduler health check |
| `/api/health` | Reverse-proxy-accessible alias used by API clients and the MCP server |

Use the OpenAPI schema as the authoritative request/response contract for API integrations.

### MCP server

The repository includes a standalone, read-only [SEC360 MCP server](mcp-server/README.md). It lets MCP-compatible AI clients investigate endpoints, users, compliance, risk, activity, application vulnerabilities, DLP exclusions, Puppet facts, Linux audits, proxy policy revisions, integration status, and the Network Map through a personal API key. It supports local stdio and Streamable HTTP transports while preserving SEC360 role, feature, and connected-integration checks.

## Repository structure

```text
sec360/
├── backend/
│   ├── app/
│   │   ├── api/             # FastAPI dependencies, schemas, and route modules
│   │   ├── collectors/      # Scheduled source collectors and scheduler
│   │   ├── core/            # Configuration, database, encryption, and security
│   │   ├── integrations/    # Integration catalog and adapters
│   │   ├── models/          # SQLAlchemy persistence models
│   │   └── services/        # Correlation, compliance, risk, SIEM, reports, etc.
│   ├── alembic/             # Database migration scaffolding
│   ├── tests/               # Backend tests
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/             # Typed API client and feature calls
│   │   ├── components/      # Shared interface components
│   │   ├── pages/           # Route-level feature pages
│   │   └── store/           # Client-side state
│   ├── nginx.conf           # Production TLS and reverse-proxy configuration
│   ├── Dockerfile
│   └── package.json
├── mcp-server/              # Read-only MCP adapter for AI clients
│   ├── sec360_mcp/          # MCP tools, configuration, and API client
│   ├── tests/
│   ├── Dockerfile
│   └── pyproject.toml
├── collector/                # Outbound Network Map collector and deployment guide
├── docker-compose.yml       # Development-oriented Compose stack
├── docker-compose.prod.yml  # Hardened production Compose stack
├── setup.sh                 # Guided deployment/bootstrap script
└── .env.example             # Environment template
```

## Important behavior and limitations

- Inventory is not limited to recently seen endpoints. Retire or remove stale records deliberately.
- Compliance requirements follow connected product scope; a disabled or never-connected integration is not automatically treated as missing everywhere.
- SentinelOne application vulnerabilities require a supported cloud deployment and are unavailable for on-premises SentinelOne.
- Network Map, Linux Audit, and Proxy Audit must be enabled under Settings → Features before their routes and APIs are available; disabling them preserves existing data.
- Linux Audit accepts the JSON schema generated by the paired Debian CIS audit project, limits reports to 15 MB and 5,000 controls, and treats exact content duplicates idempotently for automated ingestion.
- Proxy Audit requires a Symantec Management Center account that can read policies, versions, and revision content. Disabling TLS verification should be limited to trusted on-premises deployments.
- The first entity or DLP policy observation creates a baseline and should not create a change event.
- SIEM transport is HTTP(S), not native syslog on port 514.
- RADIUS users can sign in through the standard form and do not need invitation acceptance.
- Bootstrap administrator settings do not modify existing users after initial database creation.
- Stored credentials depend on the original `CREDENTIALS_ENCRYPTION_KEY`; protect and back up that key.
- Production is designed for HTTPS. Disabling secure cookies or bypassing the reverse proxy is unsupported and unsafe.
