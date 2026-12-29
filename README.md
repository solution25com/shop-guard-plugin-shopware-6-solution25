# guard25 for Shopware 6

**Security for your Shopware store, by [solution25](https://solution25.com/en/guard25/).** Leaked passwords and login
bots are blocked, a stolen password is no longer enough to get in, and a hijacked administrator account cannot switch
the protection off.

[Product page](https://solution25.com/en/guard25/) · [Get a license](https://my.solution25.com) ·
[Shopware Store](https://store.shopware.com/en/extension-partners/solution25) ·
[Book a consultation](https://solution25.com/en/contact/)

guard25 is built by solution25, Shopware Platinum Partner, made in Germany. It is also available for
[WordPress](https://github.com/solution25com/shop-guard-plugin-wordpress-solution25) and Magento.

## Six protections in one plugin

| Protection | What it does |
|---|---|
| **Two-factor login** | Every administrator confirms the login with a code from an authenticator app, required for administrators. Ten single-use recovery codes, a fresh code for sensitive changes, enforced on the server for the Admin API and for sessions that are already open. |
| **Leaked passwords** | Passwords are checked against known data breaches (Have I Been Pwned) at sign-up and on every password change, and weak administrator passwords are audited. Only the first 5 characters of a one-way hash leave the server. |
| **Email alerts** | New administrators, roles, integrations and API keys, new extensions, settings changes, suspicious logins, scan findings, lock and tampering events. Lock and tampering alerts cannot be switched off. Weekly security report and uptime alerts, also to Slack, Microsoft Teams and webhooks. |
| **Security scan** | PHP and JavaScript malware scan, file change and integrity monitoring, vulnerable Composer packages. Nine checks: server setup, file changes, public files, malware patterns, injected scripts, weak passwords, known vulnerabilities, user accounts and API keys. Full scan daily, quick scan hourly, or by hand with one click. |
| **Storefront firewall** | IP addresses are banned after failed logins and bot attacks, suspicious URLs and attack tools are blocked, trusted networks are never banned, bans can be added and lifted by hand. |
| **Configuration lock** | Security settings are locked: neither the Administration nor the Admin API can change them, only a command on the server. Unlocks expire after 24 hours at most. An off-site copy of the activity log, and an alert when the store stops reporting. |

Also included: IP reputation blocking, administrator session management and network allowlist, checkout script
monitoring (card skimmers), virtual patches for known vulnerabilities, domain, SSL and blocklist monitoring, a security
dashboard and plugin self-protection.

## Requirements

* Shopware 6.7.13 or newer
* PHP 8.2 or newer

Install the plugin, paste the license key, done. Details in [section 4](#4-installation-upgrade-and-initial-configuration).

## Pricing and license

* **$276 per store per year** ($23 a month), billed yearly, plus applicable taxes. Everything is included in one package.
* One license covers one live store and one non-public test system. Every further store or system needs its own license.
* The license renews every year and can be cancelled up to one month before the end of the term.
* Optional one-time setup by solution25: **$575 per store** (installation, two-factor login, allowlists and alerts
  configured, first scan, handover call).
* Agencies with 5 or more stores: agency packages with a Partner API for subscriptions, licenses and connected stores.
  [Ask for agency pricing](https://solution25.com/en/contact/).

Licenses are bought and managed on [my.solution25.com](https://my.solution25.com). For businesses only.

## Frequently asked questions

**Can an administrator switch guard25 off?** Not from the browser and not over the API. The attempt is refused, logged
and emailed, and the settings stay locked.

**What data leaves the server?** For the license: the store ID, domain and versions. For the leaked password check: the
first 5 characters of a password hash. For the scans and monitoring: package lists, daily counts, file fingerprints and
a copy of the activity log. Passwords and two-factor codes never leave the server. The full list is in
[section 14.2](#142-data-sent-to-solution25).

**What does the security log record?** Who did what and from which IP address, never passwords or codes.

**An administrator lost their phone.** They log in with a recovery code, or another administrator resets their
two-factor login.

**Do customers notice anything?** Only when a password from a known data breach is refused at sign-up or on a password
change.

**Does it survive updates and multiple servers?** Yes. Updates do not reset the policy, and all servers and workers share
the same lock state.

**What can guard25 not protect against?** Anyone with shell, file or database access to the server. See
[Security limitations](#23-security-limitations).

## Support

* Product page: [solution25.com/en/guard25](https://solution25.com/en/guard25/)
* Contact: [contact@solution25.com](mailto:contact@solution25.com) · +1 929 264 7602 ·
  [contact form](https://solution25.com/en/contact/) (reply within 24 hours)
* A person answers, not a chatbot.

---

# Technical documentation

`Solu1Guard25` hardens the Shopware Administration and protects its own security settings: two-factor
authentication enforced on the server, a server-managed **Configuration Lock**, protection of the plugin against
deactivation through the Administration, Administration login brute-force protection, email alerts for administrator,
extension and configuration changes, and a Security Center. It also bans IP addresses after failed customer logins and
attack probes, checks passwords against known data breaches (Have I Been Pwned), audits Administration passwords
against easily guessed ones and runs a security scan of files, content, passwords and credentials, with a cloud threat
check. guard25 needs an active license (section 14.1).

**License and legal**

* License: proprietary (`composer.json`: `"license": "proprietary"`), © solution25.
* guard25 needs a license key from [my.solution25.com](https://my.solution25.com/). Without an active key every
  protection is off (section 14.1).
* guard25 sends data to solution25: the domain, the shop ID and versions on every plan, plus further data per plan and
  setting. The complete list is in section 14.2.
* [Terms of Use](https://my.solution25.com/legal/terms-of-use?lang=en) ·
  [Privacy Policy](https://my.solution25.com/legal/privacy?lang=en)

> Verified on **Shopware 6.7.13.1 and 6.7.16, PHP 8.4, MariaDB**. Behaviour marked *environment-dependent* (proxies,
> mail delivery, scheduled tasks, deployment) must be checked on each installation.

---

## 1. Feature summary

| Area | Feature |
|---|---|
| Configuration protection | **Configuration Lock** (included in every plan, opt-in, CLI-managed, temporary unlock with automatic expiry, fail closed), trusted CLI configuration management (`solution25:guard25:config:*`), import/export, configuration integrity monitoring |
| Plugin protection | Deactivation, uninstallation, removal, update, replacement and entity-API changes of plugin rows refused over HTTP |
| Authentication | TOTP 2FA (optional / required for administrators / required for all), recovery codes, server-side enforcement on every Admin API request, mandatory enrollment for already logged-in sessions, OAuth password-grant protection, sensitive-action re-authentication, inactivity re-login with 2FA challenge, personal API key policy, Administration session list (end one or all other sessions, ended automatically after a password or 2FA change) |
| Administration login | IP lockout for password logins with escalation (IPv6 per /64), trusted networks, Administration network allowlist |
| Storefront and IP bans | Customer login brute-force bans (storefront and Store API, escalating up to permanent), attack-probe firewall (secret files, other shop systems, attack tools → site-wide ban), virtual patches for known vulnerabilities of installed versions (signed rules, request blocked, no ban), manual bans, never-banned trusted networks |
| Storefront scripts | Inventory of the scripts on the home, product, cart, checkout, login and registration pages (external sources and inline shape hashes), new scripts alerted by the guard25 cloud, approval with reason (PCI DSS 4.0 6.4.3 / 11.6.1) |
| Passwords | Have I Been Pwned range check (k-anonymity) at Administration and customer login and whenever a password is set; Administration users with a leaked password must choose a new one; periodic re-login so new breaches are found; weak-password audit of Administration password hashes against a built-in list |
| Security scan | Manual or automatic scan with 9 checks (server setup and Shopware hardening, file changes, public secret files, malware patterns, cloud threat check, scripts in content, passwords, vulnerabilities, users and API keys), single-check runs, report per check, critical/high alerts |
| Alerts | Email notifications for administrator/role/credential changes, extension lifecycle, security configuration changes, new-IP logins, 2FA events, scan findings, weak and leaked passwords, storefront bans, script approvals, shop-critical changes (payment and shipping methods, domains, sales channels, mailer settings, scripts added to CMS, theme or mail template content); emails to the affected user about their own account; cloud alerts also to Slack, Microsoft Teams and signed webhooks |
| Cloud monitoring | Uptime, domain (certificate, DNS, registration) and blocklist monitoring of the storefront by the guard25 cloud, status on the license page |
| Visibility | Security Center (Security scan, Security events, Notifications, Authentication, Storefront protection, Configuration), audit log, profile 2FA tab, 2FA column in the user list |

## 2. Threat model and trust boundaries

The plugin assumes an attacker may obtain a **fully privileged Shopware administrator account**: valid tokens, Admin API
access, browser devtools, crafted HTTP requests. Administrator access must not grant control over the security
infrastructure.

| Boundary | Trusted for | Not trusted for |
|---|---|---|
| Administration / Admin API (users and integrations) | Day-to-day work, self-service 2FA enrollment | Changing locked security settings, changing the lock, disabling or replacing the security plugin |
| Server shell (`bin/console`) | Configuration lock, configuration changes while locked, plugin lifecycle, recovery | — |
| Server environment / deployment | `APP_SECRET`, `SOLUTION25_GUARD25_CONFIG_LOCK`, `SOLUTION25_GUARD25_ALERT_EMAIL`, static YAML configuration, runtime extension management | — |

Anyone with shell, database or file-system access on the server is outside what a plugin can defend against (see
[Security limitations](#23-security-limitations)).

## 3. Requirements and compatibility

* Shopware `~6.7.13` (tested 6.7.13.1 and 6.7.16), PHP ^8.2 with `sodium` and `fileinfo`, MySQL/MariaDB with `GET_LOCK`
  (standard).
* A working Shopware mailer for email notifications (*environment-dependent*).
* Scheduled tasks or a message worker for notification retries, scans, the password audit and retention
  (*environment-dependent*). The configuration lock and its expiry do **not** depend on them.
* `TRUSTED_PROXIES` configured when running behind a load balancer/CDN.

## 4. Installation, upgrade and initial configuration

```bash
# 1. Install and activate (no extra environment variables needed)
bin/console plugin:refresh
bin/console plugin:install --activate Solu1Guard25
bin/console cache:clear
bin/console assets:install            # prebuilt Administration files ship with the plugin
bin/console scheduled-task:register
```

**The Configuration Lock is opt-in:** new installations start Unlocked. Initial configuration workflow:

```bash
#                                                                 1. configure in Settings → System → guard25 → Configuration
bin/console solution25:guard25:config:lock                     # 2. switch the lock on (recommended)
bin/console solution25:guard25:config:lock-status              # 3. verify
```

Later changes: `config:unlock --duration=30m`, or configure on the server without unlocking (`solution25:guard25:config:set`,
or `config:import` of a reviewed JSON file, see [section 6](#6-cli-reference)).

**Upgrading existing installations**

```bash
bin/console plugin:update Solu1Guard25
bin/console cache:clear && bin/console assets:install && bin/console scheduled-task:register
bin/console solution25:guard25:config:lock-status   # Unlocked (changed by "install") unless it was locked before
```

Migrations are additive: existing settings, 2FA enrollments, sessions and audit records are kept, no policy is reset.
Install, update and activation write a signed Unlocked state only when no state row exists; an existing Locked
state stays Locked. Plugin installation/update may still write the `config.xml` default of settings that do
not exist yet (this can never weaken a protection). Deployment pipelines that previously used
`bin/console system:config:set Solu1Guard25.config.*` must switch to `solution25:guard25:config:set`
(generic commands are refused while locked, see [section 5.4](#54-backend-enforcement)). Tables of modules that earlier
versions shipped stay in place after an upgrade and are dropped on uninstall without *keep user data*.

2FA enforcement and the Administration login lockout are **off** after installation; storefront login bans, the
attack-probe firewall, the leaked-password check and the weak-password audit are **on**; plugin-installation,
administrator-change, configuration-change, scan-finding and storefront-ban emails are **on** by default.

## 5. Configuration Lock

### 5.1 Modes

| Mode | Administration editing | Admin API writes | Trusted CLI | How |
|---|---|---|---|---|
| **Locked** | Read-only | Refused (403) | Allowed | `solution25:guard25:config:lock` |
| **Unlocked** (default, opt-in) | Administrators | Administrators | Allowed | `solution25:guard25:config:unlock` |
| **Temporarily unlocked** | Administrators until expiry | Administrators until expiry | Allowed | `solution25:guard25:config:unlock --duration=30m` |

Unlocking never disables a protection by itself; it only allows administrators to edit settings again. ACL,
administrator-only rule, validation, dependency checks, audit and alerts stay active in every mode. The lock itself is
never editable through the Administration, the Admin API, system-config endpoints, DAL/sync writes, sales-channel
overrides, imports or integrations.

![Configuration protection — locked](docs/screenshots/config-protection-locked.png)

*Lock status strip above the configuration in Locked Mode. **Server commands** and **Lock details** open a drawer; commands can be copied, never executed from the browser.*

![Configuration protection — temporarily unlocked](docs/screenshots/config-protection-temporary.png)

*Temporary Unlocked Mode: amber strip and header chip with expiry time and informational countdown; the server locks automatically at expiry.*

![Configuration protection — unlocked](docs/screenshots/config-protection-unlocked.png)

*Unlocked Mode: red strip and header chip with the recommendation to switch the lock on; the command is also in the Server commands drawer.*

![Persistent unlocked warning](docs/screenshots/security-center-unlocked-warning.png)

*While unlocked, every other Security Center section shows a persistent banner with the lock command.*

### 5.2 Storage of the lock state

* Table `s25_guard25_config_lock`, single row, **raw DBAL without a DAL definition**: no Admin API, sync or entity
  write can reach it; only the plugin's CLI commands write it.
* The row is **HMAC-SHA256 signed** with a key derived from `APP_SECRET` (which is not in the database). A row edited
  directly in the database fails verification and is treated as **Locked** (`source: invalid`, audited, critical alert).
* Install, update and activation write a signed Unlocked row once when none exists (opt-in). **A missing row afterwards → Locked** (deleted row, dropped table). **Unreadable → Locked** (fail closed).
* Optional infrastructure override: `SOLUTION25_GUARD25_CONFIG_LOCK=locked` in the server environment forces Locked on
  every instance; no application command can unlock while it is set.
* Shared by all application instances (no process-local state, no cache to invalidate), works on read-only file systems
  and managed hosting.
* Evaluated: Shopware's static system configuration (`shopware.system_config` YAML) — rejected for the lock itself
  (needs file edits and a cache clear, cannot express a temporary unlock, unusable on read-only deployments). Static
  values are, however, honoured for individual settings: they are shown as source *Static server configuration* and are
  always read-only.

### 5.3 Temporary unlock and expiry

* `--duration` accepts minutes or hours (`15m`, `30m`, `1h`, `2h`), minimum 1 minute, **maximum 24 hours**; invalid,
  negative or unsupported values are rejected.
* The expiry timestamp is part of the signed state and is evaluated **before every protected write**; expiry does not
  depend on scheduled tasks, cron, Messenger workers, browser timers or page refreshes.
* The expiry is recorded once (`config_lock.expired`) by the first reader after expiry.
* `solution25:guard25:config:lock` cancels a temporary unlock immediately.
* An Administration page opened while unlocked cannot save after the lock returns: the backend refuses, the page shows
  *"The configuration was locked while you were editing"* and reloads the read-only state.

### 5.4 Backend enforcement

All writes to `Solu1Guard25.config.*` go through `SystemConfigService::setMultiple()` (system-config
endpoints, `set`, `delete`, plugin install/update defaults), which dispatches `BeforeSystemConfigMultipleChangedEvent`
**once with all values before any row is written**. `ValidateSecurityConfiguration` enforces there, for every key of the
namespace — current and future fields are covered automatically, no list to maintain:

1. **Trusted scope** (entered only by the plugin's own console commands and plugin lifecycle) → allowed, still validated.
2. **Installation defaults** of keys that are not stored yet → allowed (cannot weaken anything).
3. Otherwise only when the lock state is Unlocked/Temporary — evaluated while holding the MySQL named lock
   `s25_guard25_config` (shared across instances) — and only for administrators, with validation and dependency rules.

Additional guards:

| Path | Protection |
|---|---|
| `POST /api/_action/system-config` and `/batch` | Request-level pre-check over the **whole** payload (all scopes) before the controller runs, so a batch can never be partially applied |
| `/api/system-config`, `/api/_action/sync` (entity writes, renames, deletes) | Rejected for every Admin API caller (`SystemConfigWriteGuard`) |
| Sales-channel specific values | Rejected (settings are global); existing rows are flagged by the integrity check |
| Security Center save `POST /api/_action/s25-guard25/configuration` | Goes through `setMultiple()`, so the same rules apply |
| Generic `bin/console system:config:set` and other code without the trusted scope | Refused while locked (use `solution25:guard25:config:set`) |

Rejected writes return:

```json
{ "errors": [{ "status": "403", "code": "SOLUTION25_GUARD25_CONFIGURATION_LOCKED",
  "detail": "Security configuration is locked. Configuration changes are only permitted through authorized server-side management commands (bin/console solution25:guard25:config:*)." }] }
```

Key spellings that MySQL or core would resolve to the namespace — padded keys (core trims after the event), other letter
case, accents and `ß`/`ss` (the `utf8mb4_unicode_ci` collation of `system_config`, whose unique index would otherwise let
core delete or `REPLACE` the real row), parent keys (`Solu1Guard25.config` with a nested array) and deeper
keys — are always rejected (400), on every route including DAL and sync. The check asks the database which stored keys a
request resolves to, using the column's own collation (one indexed query per configuration write). Deleting a setting
(`null`) is refused for request callers in every mode; the CLI `config:reset` stores the default instead.

Rejected requests leave every stored value unchanged and are audited (`configuration.write_rejected`, or
`config_lock.modification_attempted` for lock-like keys) with actor, IP and lock state.

**Protection against frontend manipulation (browser-verified).** With the configuration locked, removing `disabled` /
`readonly` attributes via Inspect Element, toggling fields, sending requests through the Administration's own HTTP
client, raw `fetch` with the session token, batch writes, deletion by `null` and writes to a lock-like key were all
refused with 403, and the stored values were unchanged. A locked page has no save path at all; an editing session that
outlives the unlock cannot save.

**Concurrency guarantee.** Configuration writes and lock transitions are serialized by the named lock
`s25_guard25_config` (database level, all instances): a lock enabled while a write is in progress waits for that write;
every write that starts afterwards sees the lock. If the named lock cannot be obtained within 5 seconds, the write is
refused (fail closed).

### 5.5 Configuration integrity

A keyed fingerprint (HMAC-SHA256, key from `APP_SECRET`) of all stored plugin settings is refreshed after every write
through `SystemConfigService`. A mismatch means the database was modified outside Shopware and the plugin CLI;
sales-channel rows for the namespace are flagged too. The fingerprint is verified when the Configuration page loads and by
`solution25:guard25:config:validate`; a mismatch is shown on the Configuration Protection card and raises a critical
alert (`configuration.integrity_failed`). Values are never reverted automatically. After investigating, confirm the
expected values with `config:set` or accept the stored ones with `config:validate --accept-current` (audited). This is
detection, not protection against a fully compromised server.

## 6. CLI reference

The `solution25:guard25:*` commands also answer to the `s25:guard25:*` alias. Exit codes: `0` success, `1`
invalid/refused, `2` aborted (confirmation missing). Weakening changes, unlocking and imports ask for confirmation;
`--yes` confirms in non-interactive pipelines (without it, non-interactive runs are refused).

| Command | Purpose |
|---|---|
| `solution25:guard25:config:lock` | Enable the lock (cancels a temporary unlock) |
| `solution25:guard25:config:unlock [--duration=30m] [--yes]` | Disable permanently or temporarily (max 24 h) |
| `solution25:guard25:config:lock-status [--json]` | Effective state, mode, source, last change, expiry, remaining time, recommendation |
| `solution25:guard25:config:list [--category=…] [--json]` | All settings: current, default, recommended, source, type, scope |
| `solution25:guard25:config:get <key>` | One setting with description, security impact, dependencies, CLI command |
| `solution25:guard25:config:set <key> <value> [--stdin] [--yes]` | Change one setting while locked (validated, audited); `--stdin` keeps values out of shell history |
| `solution25:guard25:config:reset <key> [--yes]` | Restore the default |
| `solution25:guard25:config:validate [--accept-current]` | Validate stored values, dependencies, overrides and integrity |
| `solution25:guard25:config:export [--file=…]` | Non-sensitive settings as JSON (the lock is never exported) |
| `solution25:guard25:config:import <file> [--dry-run] [--yes]` | Validate everything first, then apply all-or-nothing in one transaction; the lock cannot be imported |
| `solution25:guard25:audit [--limit=50] [--event=config_lock.] [--json]` | Recent audit events |
| `solution25:guard25:password-audit [--user=…] [--depth=…] [--restart] [--status] [--json] [--fail-on-weak]` | Weak-password audit (section 11) |
| `s25:guard25:reset-2fa <username>` | Reset one user's second factor (recovery) |
| `s25:guard25:unlock-ip [<ip>]` | List Administration login locks or remove the lock of one address |
| `s25:guard25:ban [<ip>] [--hours=N] [--note=…] [--remove]` | List storefront and site-wide bans, ban an address for the whole shop (permanent without `--hours`), or remove a ban and its recorded failures |
| `s25:guard25:scan [--quick] [--only=<check>] [--async]` | Run the security scan here (full by default), only changed files, or one check (`server`, `files`, `public`, `malware`, `cloud`, `content`, `passwords`, `vulnerabilities`, `users`) |
| `s25:guard25:scan:accept-files [<directory>]` | Accept reviewed file changes as the new known-good state (all, or one directory) |

```bash
bin/console solution25:guard25:config:set twoFactorMode required_admins
bin/console solution25:guard25:config:set trustedNetworks "192.0.2.0/24\n2001:db8::/32"
echo "soc@example.com" | bin/console solution25:guard25:config:set notificationRecipients --stdin
bin/console solution25:guard25:config:export --file=security.json
bin/console solution25:guard25:config:import security.json --dry-run
```

Native Shopware commands: `system:config:get` works as usual; `system:config:set` for this namespace is refused while
locked; values pinned in static YAML configuration (`shopware.system_config`) win over all of the above and are reported as
such.

## 7. Security Center (Administration)

*Settings → System → guard25* opens on the **Security scan**; the smart bar shows the lock state.
Reading needs the `s25_guard25:read` permission; changing settings needs an administrator and an unlocked
configuration. The standard plugin configuration page redirects here.

| Page | Content |
|---|---|
| Security scan | Check tiles with result and report, findings list, quick/full scan (section 14) |
| Security events | Audit log with category filters |
| Notifications | Delivery history of security emails, retry, test email, Slack/Teams/webhook channels with delivery state and *Send test message*, link to the notification settings |
| Authentication | Own 2FA, users with their 2FA state and *Reset 2FA*, locked Administration login addresses |
| Storefront protection | Active, probe and expired bans with unban, recent failed customer logins with "Ban IP" (section 13) |
| Scripts | Storefront script inventory from the guard25 cloud, external and inline scripts per page, approve / remove approval with a reason (administrators only, audited and alerted; section 13.1) |
| Configuration | All plugin settings with lock status (section 7.1) |

Outside the Security Center, the profile has a *My two-factor authentication* tab and the user list
(*Settings → Users and permissions*) shows a 2FA column.

### 7.1 Configuration

Settings are grouped by category. Each field shows its status, an input (read-only when locked) and details: key,
current/default/recommended value, security impact, prerequisites and the CLI command. Search and the filters
**All / Needs attention / Protection off / Changed from default** work across categories; only changed values are
saved.

![Read-only fields](docs/screenshots/config-locked-authentication.png)

*Locked Mode: category navigation with counts and warning markers, read-only notice, status pills and read-only fields.*

![Field details](docs/screenshots/config-field-details.png)

*Detailed information for one setting, with copyable key and CLI command.*

![Editable fields](docs/screenshots/config-editable-fields.png)

*Temporarily unlocked: fields become editable for administrators; the edited row is highlighted and the save bar shows the number of unsaved changes. Only changed values are sent.*

| Status | Meaning |
|---|---|
| Protected | Enabled / at least as strict as recommended, prerequisites met |
| Disabled | Intentionally off (the impact is explained) |
| Warning | Valid but weaker than recommended, or a key protection is off |
| Critical | A critical protection is off (e.g. 2FA disabled) |
| Information | Context value without a security direction |
| Not effective | A prerequisite setting is off, so the value has no effect |
| Read-only | Locked, pinned by static configuration, or not an administrator |

![API and OAuth security](docs/screenshots/config-api-security.png)
![Login and brute-force protection](docs/screenshots/config-login-protection.png)

## 8. Plugin lifecycle protection

Independent of the configuration lock and always active. Over HTTP (Administration, Admin API, integrations) the
security plugin cannot be:

| Operation | Covered path |
|---|---|
| Deactivated, uninstalled, updated | Core `PluginPre{Deactivate,Uninstall,Update}Event` with an HTTP request |
| Deactivated/uninstalled/removed/updated/downloaded via the extension manager | `api.extension.{deactivate,uninstall,remove,update,download}` for `Solu1Guard25` |
| Replaced by an uploaded archive | `api.extension.upload` archives containing the `Solu1Guard25/` folder |
| Switched off or deleted through the generic entity API | Every create, update and delete of a `plugin` row through `/api/plugin` and `/api/_action/sync` is refused with 403 (incl. decoy rows that reuse the plugin class to shadow the real one); core's extension manager writes plugin rows through its own services and keeps working for other plugins |
| Case variants | Technical names and class names are compared case-insensitively (MySQL collation) |

Refusals return 403 `SOLUTION25_GUARD25_LIFECYCLE_PROTECTED`, are audited (`plugin.lifecycle_blocked`) and always
alerted. CLI lifecycle (`plugin:update`, `plugin:deactivate`, deployments) stays available. Unlocking the configuration
does not relax this.

![Lifecycle attempt blocked](docs/screenshots/security-events-lifecycle-blocked.png)

**Limitation:** a plugin cannot protect itself once it is no longer loaded (files or database changed on the server).
Disable runtime extension management and restrict server/database access; that is infrastructure responsibility:

```yaml
# config/packages/z-shopware.yaml
shopware:
    deployment:
        runtime_extension_management: false
```

## 9. Administrator-specific operations and API credentials

* Self-service 2FA enrollment, verification and own password changes work in every lock mode.
* Resetting another user's 2FA requires an administrator and (with *sensitive actions*) a fresh second factor;
  non-administrators can never reset administrators. A reset withdraws every verified session of the user.
* New administrators, role/permission changes, integrations and personal API keys are audited and alerted.
* **Personal API keys** (`blockPersonalApiKeys`): new tokens from personal access keys can be blocked; keys of users who
  must use 2FA are always refused.
* Audit records have no Admin API write/delete surface; only the retention task deletes old rows.
* Notification recipients are part of the locked configuration; `SOLUTION25_GUARD25_ALERT_EMAIL` adds a recipient that
  cannot be removed from the Administration.

## 10. Two-factor authentication

TOTP (RFC 6238, SHA-1, 6 digits, 30 s) compatible with Google Authenticator, Microsoft Authenticator, 1Password and
others. Secrets are encrypted (XSalsa20-Poly1305) with an HKDF subkey of a key derived from `APP_SECRET`; the QR code
is rendered in the browser. Ten recovery codes (80 bit) are shown once and stored only as keyed HMAC hashes; each works
exactly once (atomic, tested with parallel requests).

![2FA enrollment in the profile](docs/screenshots/2fa-enrollment.png)

*Profile tab "My two-factor authentication" during enrollment (QR code and key blurred in this screenshot).*

Three states are tracked: **enrolled**, **required**, **verified** (the current session presented a factor). A verified
session follows Shopware's 10-minute token refreshes for up to *Hours a verified session survives* (default 12 h).
Optionally, user, role, integration, profile and security-setting changes require a code entered within the last
5 minutes. Resetting or disabling a user's 2FA never opens a new grace period.

### 10.1 Mandatory enrollment, also for existing sessions

An administrator without enrollment — including one logged in before the policy was enabled — is stopped on the very
next request (`403 two_factor_enrollment_required` / `two_factor_verification_required`; only status, enrollment,
verification, trust transfer and logout are allowed). The Administration replaces itself with a non-dismissable screen
that keeps the session and shows enrollment, recovery codes and **Log out**.

![2FA required](docs/screenshots/2fa-required.png)

**Inactivity re-login.** After an inactivity logout (*"Just to be safe, we logged you out"*), entering the password opens
the 2FA challenge immediately; after the code, the previous page is restored.

### 10.2 Administration sessions

Every Administration sign-in (one refresh-token chain) is tracked in `s25_guard25_admin_session` with sign-in time,
last token refresh, first and last address and browser. *Profile → Two-factor authentication* and the Authentication
page list the user's own sessions; **End** signs out one device, **Sign out all other sessions** keeps only the current
one. On the Authentication page users with `user:read` see any account's sessions, with `user:update` they end them
(only administrators can end an administrator's sessions). Ending a session deletes its refresh token, refuses further
refresh grants (`401 invalid_grant`) and restricts its current access token at once (`401 session_ended`, also on the
2FA routes), for users with and without 2FA. With `endSessionsOnCredentialChange` (on), a password change ends all of
the user's sessions, and disabling or resetting 2FA ends all other sessions. Ends are audited as `session.ended`
(`method` manual or automatic); the affected user gets an email when someone else ended them. Routes:
`GET /api/_action/s25-guard25/sessions`, `POST …/sessions/{id}/end`, `POST …/sessions/end-others`,
`GET …/sessions/user/{userId}`, `POST …/sessions/user/{userId}/end` (plan feature `two_factor`).

### 10.3 OAuth password-grant protection

| Case | Result |
|---|---|
| Password only, 2FA required | Token is restricted (403 on products, orders, settings, users, extensions, profile) |
| Password + valid second factor | Full access for this session |
| 2FA not required | Unchanged Shopware behaviour |
| Token issued before the policy changed / refresh of an unverified token | Restricted |
| Replayed TOTP code / recovery code | Rejected (also under parallel submission) |
| Integration `client_credentials` (SWIA) | Unaffected by 2FA |
| Personal access key (SWUA) of a user who must use 2FA | Refused |
| Storefront / Store API customer login | Unaffected |

## 11. Weak password audit

On by default (`weakPasswordAuditEnabled`). Compares the stored password hash of every Administration account with a
list of easily guessed passwords, using `password_verify()` exactly like a login would. The list is **built into the
code** and cannot be extended from the Administration: well-known passwords (`123456`, `P@ssw0rd`, `Passwort1!`, …)
and about 250 words — brand and platform words (`shopware`, `solution25`, `solution`, `sol25`, `s25`, `admin`,
`passwort`, `shop`, `demo`, …), roles and teams (`support`, `verkauf`, `buchhaltung`, `agentur`, …), other shop
systems and tools, cities (Prishtina, Tirana, Bremen, Berlin, München, Wien, …), seasons and months, football clubs
and common favourites — each with the patterns people use to pass length rules: capitals, leetspeak (`S0lut10n25`,
`Adm1n`), `1`, `123`, `!`, `#`, `1!`, `123!`, years (`Shopware2026!`, `Solution2025`) and more. Most likely
candidates are tested first.

* **Why the list is hardcoded:** if administrators could add words (a setting, or values taken from the shop name,
  sales channel names or user names), an attacker with an admin account could plant a guess — e.g. rename a sales
  channel or another user's first name — and watch whether that account gets flagged. The audit would become a
  password oracle. Therefore no Administration-editable value feeds the hash audit.
* **Depth** (`weakPasswordAuditDepth`): *quick* ≈500, *standard* ≈2,500 (default), *thorough* ≈12,000 candidates per
  account. Each test costs one full hash round (≈0.07 s at bcrypt cost 10, ≈0.28 s at cost 12), so the audit runs in
  time-limited batches (hourly task, 120 s per run) and resumes where it stopped; an account is checked once per password
  and again only when its password changes.
* **Privacy**: the matching password is never stored, logged, e-mailed or shown — only the account, the pattern
  category (common password / built-in word) and the progress. A SHA-256 fingerprint of the hash detects password
  changes.
* **Reporting**: the scan's *Passwords* check, events `password.weak_detected` (critical for administrators, high
  otherwise) and `password.weak_resolved` (*Security events → Passwords*), alert e-mail to administrators and the
  affected user (`notifyWeakPasswords`).
* **CLI**: `bin/console solution25:guard25:password-audit [--user=NAME] [--depth=quick|standard|thorough] [--restart]
  [--status] [--json] [--fail-on-weak]` runs to completion with progress (exit code 2 with `--fail-on-weak` when a weak
  password is known). One audit runs at a time (MySQL named lock).

## 12. Leaked passwords (Have I Been Pwned)

On by default (`leakedPasswordCheck`). Only the first 5 characters of the password's SHA-1 hash are sent to the
guard25 license service, which looks the range up in Have I Been Pwned (k-anonymity range API with padding); the
password and its full hash never leave the server, and
no checkable copy of a password is stored. The service being unreachable never blocks a login (fail-open, checked again
next time).

* **Administration login**: a successful password login is checked. A leaked password marks the account; every Admin API
  request of that user then answers 403 `password_change_required` (after the 2FA gate: the second factor always comes
  first). The login screen shows a "Choose a new password" step (how often the password was leaked, new password twice);
  the new password must differ, meet Shopware's minimum password length (at least 8 characters) and not be leaked itself.
  Core then invalidates all older tokens, so the user logs in again with the new password. An already running session
  that hits the restriction is parked and resumed on the login screen like the 2FA restriction (no password needed to
  get there).
* **New passwords**: Administration and customer passwords that are leaked are refused when they are set (user
  create/update, profile, recovery, customer registration, change and reset; `SOLUTION25_GUARD25_PASSWORD_LEAKED`).
* **Re-check** (`adminPasswordRecheckDays`, default 30, 0 = off): stored password hashes cannot be checked against new
  breaches, so Administration users whose last password check is older than this have their sessions ended and log in
  with their password again, which checks it.
* **Customers**: a leaked password at customer login is only recorded and listed in the scan report (*Passwords*); the
  customer is not blocked.

Events: `password.leaked_login` (alert to the owners), `password.leaked_replaced`.

## 13. Login protection, IP bans and attack-probe firewall

**Administration login lockout** (`protectLogin`, off by default): failed password grants on `POST /api/oauth/token`
lock the address after `loginThreshold` (3) failures for `lockMinutes` (30), escalating on repeated locks; IPv6 per /64;
row locks; HTTP 429. Storefront and Store API are never affected. Locked addresses are listed on the Authentication page
and removed there or with `s25:guard25:unlock-ip <ip>`.

Storefront bans protect the storefront and Store API and are kept in `s25_guard25_ip_ban`
(*Security Center → Storefront protection*):

* **Customer login bans** (`storefrontLoginProtection`, on): `storefrontLoginThreshold` (5) failed customer logins of one
  address within `storefrontLoginWindowMinutes` (15), counted across usernames (IPv6 per /64), ban the address from the
  login and account pages of the storefront and Store API (`SOLUTION25_GUARD25_IP_BLOCKED`, 403). Escalation: first ban
  `banFirstHours` (1), repeated bans within `banEscalationDays` (30) `banRepeatHours` (24), permanent from ban number
  `banPermanentAfter` (3; 0 = never). Alert `storefront_login.ip_locked`, aggregated per cooldown
  (`notifyStorefrontLockouts`).
* **Attack-probe firewall** (`probeBlocking`, on): the first request for secret files (`.env`, `.git`, backups, …), other
  shop systems (`wp-admin`, `xmlrpc.php`, …) or attack tools bans the address for the whole shop (storefront, Store API
  and Administration) with the same escalation. The scanner's own requests carry an HMAC header and are never banned.
* **Manual bans**: from the Storefront protection page or `s25:guard25:ban`, for the whole shop, temporary or permanent.
  Your own address cannot be banned from the Administration.
* **Trusted networks** (`trustedNetworks`, IPv4/IPv6 addresses and CIDR ranges) skip the IP lockout and IP bans, never
  authentication or 2FA. With `neverBanPrivateIps` (on), private and loopback addresses are never banned either.
* Failed logins and expired bans are removed by the retention task.
* **Virtual patches** (plan feature `virtual_patching`): the signed detection rules carry request patterns (method,
  path, query, body, headers) for known vulnerabilities of the installed Shopware and extension versions. A matching
  request gets 403 (`GUARD25_REQUEST_BLOCKED` as JSON for API calls, plain text otherwise) and
  `firewall.virtual_patch_blocked` is logged once per patch and address in 10 minutes. The address is never banned and
  trusted networks are not exempt. The rules are refreshed every 6 hours; a pattern that fails to run lets the request
  through and logs `firewall.virtual_patch_error` once a day. The license page shows the patches the service has for
  the shop's versions as *available* and the patches in the signed rules this shop holds (with the rules version) as
  *applied on this shop*.

**Administration network allowlist** (`adminAllowlistEnabled`, off; `adminAllowlist`, IPv4/IPv6 addresses and CIDR
ranges; plan feature `ip_blocking`): when enabled, the Administration page, password and refresh grants, personal API
keys (SWUA) and every Admin API request with a user token are refused from other addresses (403, `network_not_allowed`
for API requests). Integrations (`client_credentials` with SWIA keys), the storefront and the Store API are not
affected. Blocks are audited as `admin_login.network_blocked` (once per address and kind in 10 minutes) and alerted.
Saving a list that does not contain your own address is refused, enabling it with an empty list is refused. Way out:
`bin/console solution25:guard25:config:set adminAllowlistEnabled false` or `SOLUTION25_GUARD25_ADMIN_ALLOWLIST=off` in
the server environment. The Authentication page shows the status and your current address.

### 13.1 Storefront scripts

With `script_monitoring` the plugin reads the HTML of the home, product, cart, checkout, login and registration pages
it serves (GET, status 200, at most once every 10 minutes per page, after the response is sent) and records the
external script sources (with or without an integrity hash) and the shape hash of every inline script (SHA-256 of the
code without strings, numbers and whitespace). Changes are reported to the guard25 cloud (`/v1/scripts/report`) within
15 minutes, unchanged inventories every 6 hours. The cloud learns for 24 hours, then alerts new script hosts and new
inline code on the checkout. *Security Center → Scripts* shows the inventory; administrators approve or remove the
approval of a script, a host or an inline shape with a reason (`scripts.approval_changed`, audited and emailed). The
collection never changes or delays a response.

## 14. Security scan

*Security Center → Security scan.* Scans run only when started (buttons *Quick scan* / *Start full scan*, "Run this check"
in a check's report, or `s25:guard25:scan`); `automaticScans` (off) adds a daily full scan and an hourly quick scan.
Each check is a tile that opens its report: result, findings with ignore/reopen (file changes can only be accepted, so
later edits stay visible) and "Run this check". The page updates live while a scan runs.

| Check | What it does |
|---|---|
| Server setup | PHP end of life, missing proxy configuration (all clients from one address), free disk space, stuck background jobs, `.env` permissions, Shopware hardening (`APP_ENV`, debug mode, HTTPS `APP_URL`, trusted hosts, weak `APP_SECRET` judged locally, disabled rate limiters, admin worker, HTML sanitizer, the storefront's security headers). The plugin sends these facts (versions, counts, task names; no paths, no addresses) to the license service, which returns the findings |
| File changes | SHA-256 snapshot of the shop's code; new, changed and deleted files (including plugin files) are findings until accepted (`s25:guard25:scan:accept-files`). A file that cannot be read is not counted as checked: it is reported as `file_unreadable` and the check stays incomplete (unknown) until a complete rescan reads it. Compiled storefront JavaScript that no installed extension shipped is reported and checked for skimmer patterns by the license service |
| Public files | Requests the shop's own URLs for secret and backup files that would be downloadable (`publicFilesCheck`); the file names in the web root (two levels, without media, theme and bundle folders) are checked by the license service for dumps, archives, logs and `.DS_Store` (needs the security scan, Pro) |
| Malware | The license service compares every file with the official release of its Composer package (GitHub packages from `vendor/composer/installed.json`), checks code in the web root or `files/`, double extensions and known web-shell, skimmer and obfuscation patterns. Files are sent as path, size and checksums; the content of a file is only sent when the service has no verdict for it yet. Changed files that match the official package release are accepted automatically. When the service is unreachable or not in the plan, the check fails or is skipped and files stay unchecked (never passed) |
| Cloud threat check | Checks the SHA-256 fingerprint of every new or changed file (including archives outside `vendor/`) against a cloud threat database with dozens of security engines; files are never uploaded. Needs a plan with the cloud threat check (section 14.1). The report shows the check log |
| Content | Script code stored in the database: the script, frame, meta refresh, event handler and `javascript:` fragments of products, categories, CMS pages, snippets, mail templates and settings are sent with the shop's domain names to the license service, which reports obfuscated code, redirects, hidden frames, scripts from unknown hosts and other inline script. Customer records are checked locally and never sent |
| Passwords | Administration accounts with a weak (section 11) or leaked password, legacy password hashes, customers with a leaked password (login) or an obvious password (`customerPasswordCheckLimit` per full scan, built-in list only) |
| Vulnerabilities | Plugin updates and, with `advisoryCheckEnabled` (on; sends package names and versions to the license service, which matches them against the Packagist advisory database), known advisories for installed Composer packages. Needs vulnerability alerts |
| Users and API keys | Integrations with full admin rights, unused (`credentialUnusedDays`) or old (`credentialMaxAgeDays`) integrations and access keys |

New critical and high findings send one summary alert (`scan.new_findings`, `notifyScanFindings`).

### 14.1 guard25 license

guard25 needs an active license. Without one (not activated, lapsed, disconnected, replaced) every protection is
switched off; only the license page and the plugin lifecycle protection stay active, and license changes are still
recorded and alerted. One license protects one shop. The plan decides which features run. Plans and their features are
kept on the license service and can change there; the license page lists the features of the plans on sale (names
from the license service, no plan names or prices) and links to my.solution25.com to buy a key, and the features of a
plan reach the shop with its signed access token (`License\Feature`).

* **Activate**: *Account → License* in the Security Center → paste the key (`S25-SW-…`; a WordPress key `S25-WP-…` is refused) → *Activate*
  (administrators), or `bin/console solution25:guard25:license activate <key>`. Keys are bought and managed on
  my.solution25.com.
* **One shop per license**: a license is bound to the shop ID plus the shop's domain (`APP_URL`). A copy of the shop on another
  domain, or the same shop after a domain change, counts as a new shop: it is shown as *Shop address changed* and
  connects only if the license is not used anywhere else. Free the old address on my.solution25.com.
* **Replace / Disconnect**: replacing a working license or disconnecting the shop asks for the password and, if
  enrolled, a two-factor or recovery code; the old key is released on the license service, so it can be used on
  another shop. Disconnecting does not deactivate or uninstall the plugin: it stays installed and keeps its settings
  and data, but its protections stop until a license is installed again. `deactivate --force` (CLI) removes the
  license locally only.
* **Check-in**: the shop checks in hourly (scheduled task `solution25_guard25.license_refresh`, with a fallback after
  Admin API requests) and renews its signed access token. Plan changes apply automatically. If the subscription lapses
  the plugin switches off; if the shop was disconnected on my.solution25.com it stays off until *Reconnect* or
  `solution25:guard25:license reconnect`. If the service cannot be reached, the license stays usable until its access
  token expires.
* **Features outside the plan**: routes answer `403 feature_not_in_plan`, the Security Center shows the page locked,
  scan checks are shown as *Not in your plan* (also before the first scan) and reported as skipped, never as passed, and
  settings of those features are shown read-only with *Not in your plan* (saving stays possible, the value has no
  effect). The Configuration Lock is part of every
  plan; without an active license settings stay admin-only and validated, but the lock is not enforced.
* **Status**: `solution25:guard25:license` (`--json`) or the license page. The key is stored encrypted on the server
  and never shown again; only a masked hint is displayed.
* **Service**: the license service address and its public signing key are built into the plugin. For development
  and testing they can be overridden with `SOLUTION25_GUARD25_API_URL` and `SOLUTION25_GUARD25_API_PUBLIC_KEY` in
  the server environment, and the license page's "Get your license" / "Manage" link with
  `SOLUTION25_GUARD25_PORTAL_URL`; the overrides are ignored unless `APP_ENV=dev`.
* **Server features**: these run on the license service, which checks the plan on every call, so they cannot be
  switched on by changing plugin code. The scheduled task `solution25_guard25.cloud_sync` (every 5 minutes, with a
  fallback after Admin API requests) keeps them in sync; the license page shows their status.
  * Leaked passwords: range lookups through the service (section 12).
  * Detection rules (firewall): signed by the service, bound to this shop, valid 30 days, refreshed daily. Without them
    probe blocking is off.
  * Scan checks (malware scan, security scan): file facts (`/v1/sw/scan/files`; path, size, checksums, content only when
    asked) and site facts (`/v1/sw/scan/site`) are judged by the service; finding texts stay in the plugin.
  * Vulnerability alerts: the vulnerability check sends the Composer package list; the service also emails the
    shop's recipients about new advisories for that list.
  * Security reports: a daily snapshot of counts (open findings, failed logins, blocked IPs, administrators with
    and without 2FA, leaked and weak passwords, scan age); the service emails a weekly report for this shop to its recipients.
  * Off-site activity log (setting `offsiteLogEnabled`, on): every audit entry written while the setting is on and the
    plan includes it is marked pending and copied to the service within minutes, so deleting the local log does not
    erase it. An entry is marked sent only when the service confirms it; an entry the service refuses is kept locally
    as failed with the reason (not retried, logged as `cloud.offsite_log_rejected`, counted on the license page) and
    does not hold up later entries. Each upload carries the shop's log generation, created once and removed with the
    tables on a full uninstall, so a reinstall starts a new log on the service instead of colliding with the old ids.
    Switching it off still sends the entries up to and including the switch-off itself, so the recipients are alerted;
    nothing after it is sent. Off-site alerts: the service emails the shop's
    recipients about critical events and when the shop stops checking in.
  * Recipients of all service emails: the addresses in `notificationRecipients` (and `SOLUTION25_GUARD25_ALERT_EMAIL`),
    sent with the check-in; without any, the license owner. When the list changes, the previous recipients are told.
  * IP reputation: a list of known attacker addresses refuses Administration and customer logins from them
    (trusted networks exempt; event `firewall.reputation_blocked`).
  * Uptime monitoring: the check-in sends the storefront address; the service requests it every 5 minutes and
    emails the recipients when the shop goes down and comes back.
* **Data sent**: see section 14.2.

### 14.2 Data sent to solution25

guard25 talks only to the solution25 license service (my.solution25.com); it sends nothing to other parties. Every
request carries the User-Agent `guard25-Shopware-Plugin`, and the service sees the server's IP address like any HTTP
request. Calls to server features also carry the shop's signed access token. This is the complete list of what is
sent:

**With every license (while a license is installed)**

| When | Data |
| --- | --- |
| Activation, reconnect (`/v1/licenses/activate`) | License key; installation ID (Shopware shop ID plus the first 12 hex characters of the SHA-256 hash of the `APP_URL` host); platform `shopware`; product `guard25-shopware`; Shopware version; guard25 version; domain (host of `APP_URL`) |
| Replace, disconnect (`/v1/licenses/deactivate`) | License key, installation ID, product |
| Hourly check-in (`/v1/licenses/check-in`) | Shopware version, guard25 version, domain |
| License page before activation (`/v1/catalog`) | Nothing besides the request itself |
| Service status, detection rules (`/v1/services/status`, `/v1/rules`) | Nothing besides the request and the access token |
| Leaked-password check (`/v1/passwords/range`, setting `leakedPasswordCheck`) | The first 5 characters of the SHA-1 hash of the password being checked (Administration and customer password logins, new Administration and customer passwords, including customer registration). Never the password or its full hash |

**When the server feature is in the plan**

| When | Data |
| --- | --- |
| Check-in, uptime, domain, blocklist or script monitoring | The storefront address (first active storefront domain, else `APP_URL`) |
| Check-in, alert channels | Up to 5 configured channels: type (`slack`, `teams`, `webhook`), URL and the webhook signing secret |
| Alert channel test (`/v1/alert-channels/test`) | Nothing besides the request and the access token |
| Script monitoring (`/v1/scripts/report`, `/v1/scripts/list`, `/v1/scripts/approve`) | Per recorded page: page type, URL without query, script sources with integrity flag, inline shape hashes, time; approvals: items and reason |
| Check-in, service emails (off-site alerts, uptime monitoring, vulnerability alerts, security reports) | Up to 10 alert recipient email addresses (`notificationRecipients` and `SOLUTION25_GUARD25_ALERT_EMAIL`) |
| Vulnerability check (`/v1/vulnerabilities/check`, setting `advisoryCheckEnabled`) | Names and versions of up to 3000 Composer packages from `composer.lock`, including `packages-dev` (`dev-` versions excluded) |
| Daily security report snapshot (`/v1/reports/snapshot`) | The date and counts: open findings (critical, high, medium), failed Administration logins, failed customer logins and banned IPs of the last 24 hours, active administrators, administrators without 2FA, leaked passwords, weak passwords, hours since the last scan |
| Cloud threat check (`/v1/threat-check`) | SHA-256 hashes of new and changed files, 50 per request. No file contents or paths |
| Malware scan (`/v1/sw/scan/files`) | Installed Composer package names and versions; for new and changed files: path, size and checksums, and the file content only for files the service asks for (not judged yet) |
| Security scan, server setup and content (`/v1/sw/scan/site`) | Server facts (PHP version, counts, scheduled task names, hardening flags and the storefront's security header values; never `APP_SECRET`, only whether it is weak; no paths, no addresses); script, frame, meta refresh, event handler and `javascript:` fragments of products, categories, CMS pages, snippets, mail templates and settings, with the shop's domain names. Customer records are never sent |
| Email alerts (`/v1/alerts`) | Up to 50 alerts per request: event, severity, subject, the alert lines (may contain user names, email and IP addresses) and time; the service emails them to the alert recipients |
| Activity history (`/v1/activity/list`) | Paging parameters; the service returns this shop's off-site entries |
| Off-site activity log (`/v1/activity`, setting `offsiteLogEnabled`, on) | The shop's random log generation and every audit log entry: id, event name, time and up to 32 logged fields (each at most 2000 characters) from this list: `user_id`, `actor_id`, `actor`, `client_ip`, `method`, `result`, `setting`, `source`, `severity`, `target`, `role`, `count`, `extension`, `extension_type`, `version`, `previous_version`, `observation`, `old_value`, `new_value`, `changes`, `path`. These hold personal data: Administration user names and IP addresses, and for customer login bans the IP address and the email address or user name entered at the failed login. Switching the setting off still sends the entries up to and including the switch-off |
| IP reputation (`/v1/ip-reputation`) | The version of the list the shop holds, and up to 500 bans since the last sync: banned address (IPv4, or IPv6 as the banned network, /64 by default, /48 to /128; private and reserved ranges are never sent), reason (`probe`, `manual`, `storefront_login`, `admin_login`), time. Sent without the usage-data consent (network security, GDPR recital 49) |

**Usage data, only with the administrator's consent** (given by activating on the license page, which lists this data and the terms; sent with the hourly check-in)

PHP version; the features of the plan; counts of open scan findings, failed Administration and customer logins of the
last 7 days and IPs banned in the last 7 days; the locale of the system language.


## 15. Email notifications

Every alert is derived from an audit event and written to a durable outbox (`s25_guard25_notification`) with a
deduplication key; delivery runs after the response/command and is retried with backoff
(`solution25_guard25.deliver_notifications`), filtered by `notificationMinSeverity`; repeating alerts are throttled by
`notificationCooldownMinutes`.

* **Cloud delivery** (plan with email alerts, license active): administrator alerts are one outbox row per audit event
  with channel `cloud`, sent in batches of up to 50 to the guard25 cloud (`/v1/alerts`), which emails the license's alert
  recipients (`notificationRecipients` and `SOLUTION25_GUARD25_ALERT_EMAIL`, sent with the check-in; without any, the
  license owner). Shopware's `core.mailerSettings.disableDelivery`, staging mode or a changed SMTP server cannot silence
  them. The alert carries the audit event name, severity, subject and the plain-text lines (no recipients, no secrets).
  If the cloud answers `feature_not_in_plan`, the license is inactive or disconnected, the request is rejected, the
  last attempt failed or the alert is older than 110 minutes, the row is marked *fallback* and the alert is queued as
  local mail to the recipients below; each fallback is audited as `notification.cloud_fallback` (`result` = reason,
  `count`).
* **Local delivery** (no cloud email alerts, fallback rows, owner emails): one row per recipient, sent with the Shopware
  mailer. Recipients are the active administrators plus `notificationRecipients` and `SOLUTION25_GUARD25_ALERT_EMAIL`.
  If Shopware mail delivery is disabled the row is *suppressed*, never *sent*.
* **Shop-critical changes** (`notifyShopChanges`, on; plan feature `activity_log`): payment method created, deleted,
  handler changed (critical) or switched on/off; shipping method switched on/off; sales channel domain added or changed
  (critical) or removed; sales channel switched on/off or its Store API access key changed; mailer settings and the
  shop email address changed (secrets shown as "Secret value changed (not recorded)"); scripts, inline event handlers,
  iframes or forms added to CMS slot configuration, theme configuration or mail templates (`content.script_injected`,
  critical when a foreign host is loaded). Audit events `shop.payment_method_changed`, `shop.shipping_method_changed`,
  `shop.domain_changed`, `shop.sales_channel_changed`, `shop.setting_changed`, `content.script_injected`, with actor.
* **Chat and webhook channels** (plan feature `alert_channels`): `alertSlackUrl` (`https://hooks.slack.com/…`),
  `alertTeamsUrl`, `alertWebhookUrl` (HTTPS, port 443) and `alertWebhookSecret` (16-128 printable characters, signs the
  webhook body) are sent with the hourly check-in, and right after a change, so the cloud posts its alerts there too.
  They are sensitive: stored encrypted, never returned by any API, and the audit shows only "set (host)". *Send test
  message* on the Notifications page (`POST /api/_action/s25-guard25/alert-channels/test`, audited as
  `notification.channel_test`) asks the cloud for a test post; the page shows each channel's last delivery or error.

The Notifications page shows which route is active and whether Shopware mail delivery is switched off.

Emails use one HTML layout (logo, severity badge, facts table, recommendation, button to the Security Center) and a
plain-text part with the same facts.

| Source | Events (setting) |
|---|---|
| Administrators | Users created, deleted, promoted, demoted, (de)activated, email/password changed; roles and permissions; integrations and personal API keys; 2FA reset or disabled (`notifyAdminChanges`) |
| Extensions | Plugin/app installed (`notifyPluginInstall`), activated/deactivated (`notifyPluginLifecycle`), updated (`notifyPluginUpdate`), uninstalled (`notifyPluginRemoval`) |
| Sign-ins and 2FA | Administration login locks (one email per cooldown) and lock removals, login from a new IP, recovery code used, repeated failed 2FA codes (`authFailedTotpThreshold` within 15 minutes) (`notifyAuthentication`) |
| Passwords | Weak Administration password (`notifyWeakPasswords`), leaked password at login |
| Storefront | Customer login bans (`notifyStorefrontLockouts`) |
| Scan | New critical/high findings (`notifyScanFindings`), new advisories (`notifyAdvisories`) |
| Configuration | See below (`notifyConfigChanges`) |

**Owner emails** (`ownerNotificationsEnabled`, on): the affected user is also emailed about events on their own account
(new IP, password/email change, 2FA reset, recovery code use, failed 2FA codes, permission changes, weak password).
Owner emails always use the Shopware mailer, also when administrator alerts go through the cloud.

Configuration events: lock disabled, temporary unlock (with expiry), lock enabled, expiry, invalid lock state, lock
modification attempts, rejected changes (aggregated per cooldown), weakening changes, imports, resets, integrity
failures, lifecycle attempts. **Lock disabled/temporary, invalid state, lock modification attempts, lifecycle attempts,
integrity failures and every weakening change are always sent** — they cannot be silenced by the notification settings,
also not by the same change. Example subject: `[guard25] Security Configuration Temporarily Unlocked` with
shop, environment, duration, actor and recommendation. Delivery failures never relax enforcement.

![Notifications](docs/screenshots/security-notifications.png)

## 16. Audit logging

`s25_guard25_audit` (UTC) plus the same sanitized record in Shopware's Monolog log. Only allowlisted scalar fields are
stored — passwords, tokens, TOTP secrets, recovery codes and secret configuration values have no field to go into.
Configuration events record key, old/new value, severity (weakening = high), actor (Administration user, integration,
or `CLI (system user … on host …)` — the human behind a shell is never claimed), source, IP and whether the change was
a trusted CLI change or made during an unlocked period. Records are kept for `auditRetentionDays` (90) and IP records
for `ipRetentionDays` (30) by the daily `solution25_guard25.cleanup` task. For tamper resistance, forward Shopware's log
channel to an external destination.

**History on guard25 cloud** (off-site activity log): the Security events page has a second view that pages
through the off-site copy of this shop's events (`GET /api/_action/s25-guard25/cloud-activity?before=&limit=`, ACL
`s25_guard25:read`, at most 100 per page, only this shop). It reads the service's `/v1/activity/list`; events deleted from
the local log stay visible there. Without the plan feature, without an active license or when the service is
unreachable, the view says so instead of showing an empty history.

![Configuration events](docs/screenshots/security-events-config-lock.png)

## 17. Multi-instance deployments

* Lock state, integrity reference and named lock live in the shared database: all web servers, containers and workers
  see the same state immediately; no cache clearing is needed for lock changes.
* Long-running workers re-read the state for every write.
* `APP_SECRET` must be identical on all instances (it already has to be for Shopware); changing it invalidates enrolled
  2FA, the lock signature (→ Locked, re-run `config:lock`) and the
  integrity reference (→ `config:validate --accept-current`).
* Environment overrides (`SOLUTION25_GUARD25_CONFIG_LOCK`, `SOLUTION25_GUARD25_ALERT_EMAIL`) must be set on every instance.

## 18. Testing

```bash
# Unit (host)
for t in Totp SecretCipher RecoveryCodes TrustedNetworkMatcher LockoutDuration PersonalCredentialPolicy; do
  php -d zend.assertions=1 -d assert.exception=1 custom/plugins/Solu1Guard25/tests/${t}Test.php; done
# Integration (container, real HTTP kernel, rolled back)
for t in ConfigurationValidation TwoFactorPersistence AuthenticationFlow MandatoryTwoFactor LoginProtection NonAdminAuthorization \
         Notification Monitoring OwnerNotification Retention Concurrency ConfigLock WeakPassword LeakedPassword Firewall License LicenseGate CloudServices CloudAlert CloudScan CloudFeatures AdminSession AdminAllowlist ShopChange PasswordConfirmation; do
  ddev exec php -d zend.assertions=1 -d assert.exception=1 -d memory_limit=512M custom/plugins/Solu1Guard25/tests/${t}Test.php; done
ddev exec php custom/plugins/Solu1Guard25/tests/PluginLifecycleNotificationTest.php   # real CLI lifecycle + Mailpit (local only)
```

`ConfigLockTest` covers every write path while locked and unlocked (settings API, DAL, sync, Security Center,
integrations, CLI), non-canonical keys, temporary unlock and expiry, tampering, the named lock, integrity detection, all
CLI commands, lifecycle protection over every HTTP path and forced notifications.

## 19. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 403 `SOLUTION25_GUARD25_CONFIGURATION_LOCKED` when saving | Expected while locked: `solution25:guard25:config:unlock --duration=30m` or `config:set` |
| Lock shows source *invalid* | The lock row was edited outside the CLI or `APP_SECRET` changed; investigate, then `config:lock` |
| Lock shows source *unavailable* | Migrations missing: `database:migrate Solu1Guard25 --all`, then `config:lock-status` |
| `config:unlock` refused "enforced by the environment" | `SOLUTION25_GUARD25_CONFIG_LOCK=locked` is set on the server |
| Integrity *failed* | Settings changed directly in the database; `config:validate`, then `config:set` or `config:validate --accept-current` |
| `system:config:set` refused | Use `solution25:guard25:config:set` |
| 403 `SOLUTION25_GUARD25_LIFECYCLE_PROTECTED` | Expected: manage the plugin with `bin/console plugin:*` |
| Notifications *suppressed* | Shopware mail delivery disabled or no recipient |
| Notifications stay *pending* | Scheduled tasks not running |
| Everybody locked out together | Proxy without `TRUSTED_PROXIES`; `s25:guard25:unlock-ip` |
| 403 `SOLUTION25_GUARD25_IP_BLOCKED` | The address is banned (Storefront protection page); `s25:guard25:ban <ip> --remove` |
| Login screen asks for a new password | The password was found in a data breach; choose a new one (section 12) |
| Cloud threat check skipped or incomplete | Needs an active license whose plan includes the cloud threat check (section 14.1); check `solution25:guard25:license`. Files not checked yet are checked by the next scan |

## 20. Emergency recovery

All recovery requires server access, is explicit and audited.

| Situation | Action |
|---|---|
| Lost authenticator, has recovery codes | Sign in with a recovery code, re-enroll |
| Lost codes too | Another administrator: *Authentication → Users → Reset 2FA* |
| Last administrator locked out | `bin/console s25:guard25:reset-2fa <username>` |
| Own IP locked (Administration login) | `bin/console s25:guard25:unlock-ip <ip>` |
| Own IP not in the Administration network allowlist | `bin/console solution25:guard25:config:set adminAllowlistEnabled false --yes` or `SOLUTION25_GUARD25_ADMIN_ALLOWLIST=off` |
| Own IP banned (storefront or attack-probe ban) | `bin/console s25:guard25:ban <ip> --remove` |
| 2FA must be relaxed temporarily | `bin/console solution25:guard25:config:set twoFactorMode optional --yes` (re-enable afterwards) |
| Invalid/corrupted/missing lock state | `bin/console solution25:guard25:config:lock` (rewrites a valid locked state) |
| Configuration must be edited in the UI | `bin/console solution25:guard25:config:unlock --duration=30m --yes` |
| Failed configuration import | Nothing was applied (all-or-nothing); fix the file, `--dry-run`, import again |
| Invalid stored value | `bin/console solution25:guard25:config:validate`, then `config:reset <key>` |
| `APP_SECRET` changed | Reset 2FA for affected users (`s25:guard25:reset-2fa`) |
| Plugin must be disabled | `bin/console plugin:deactivate Solu1Guard25` (stops every protection) |

There is no global "disable everything on error" path: unexpected errors in a check fail that check (Unknown), and
configuration writes fail closed.

## 21. Uninstall and rollback

`plugin:update` to an earlier version is possible; the lock table stays and older versions ignore it. Uninstall with
*keep user data* keeps all tables (including the lock state and audit log) and restores the settings on reinstall.
Uninstall **without** it deletes all of the plugin's stored settings and all of its tables; a reinstall starts with
defaults and Unlocked (opt-in) again.

## 22. Configuration reference

`bin/console solution25:guard25:config:list` prints every setting with default, recommended value, source and type;
`config:get <key>` prints the full documentation. The same information is shown on the Configuration page. Defaults and
recommendations live in `src/Resources/config/config.xml` and `src/Resources/config/config-meta.php`.

## 23. Security limitations

* **Server access**: anyone with shell, file-system or database access (and `APP_SECRET`) can change settings, the lock,
  the audit log and plugin files. The lock signature and the integrity fingerprint detect database edits made without
  `APP_SECRET`, nothing more.
* **2FA secrets and APP_SECRET**: TOTP secrets and recovery-code hashes are keyed only by `APP_SECRET`. Whoever has a
  database copy and `APP_SECRET` (for example from a downloadable `.env`, which the scan flags, or a publicly known
  default from a hosting image) can read every second factor. Keep `APP_SECRET` unique per shop and out of the web root.
* **Self-protection**: once the plugin is not loaded it protects nothing; deactivation via CLI or file removal is not
  preventable by a plugin. Keep runtime extension management disabled and monitor deployments externally.
* **License dependency**: when the license lapses, is disconnected on my.solution25.com or its token cannot be renewed
  for 72 hours, every protection switches off, including mandatory two-factor login and the Configuration Lock (an
  alert is sent). Someone controlling the subscription or the shop's outbound connection can therefore turn
  protection off. An administrator can also disconnect the license in the Administration with their password (and
  two-factor code if enrolled); on plans without two-factor login the password alone is enough. Monitor the license
  alerts.
* **Alert channel**: with cloud email alerts, administrator alerts do not depend on Shopware's mailer. Without them,
  for fallback rows and for owner emails, an administrator can disable mail delivery or point SMTP to another host
  (Shopware settings, not locked by this plugin) before attacking, so "forced" alerts can still be lost. The cloud
  emails only the license's alert recipients, so active administrators that are not listed in `notificationRecipients`
  no longer receive administrator alerts; the recipient list itself is protected by the Configuration Lock and changes
  are announced to the previous recipients. The cloud holds back alerts of the same event within one minute and caps
  each subscription at 30 alerts per hour (held alerts are counted, not retried). For a trusted local channel configure
  the mailer through `MAILER_DSN` in the server environment, set `SOLUTION25_GUARD25_ALERT_EMAIL`, and forward Shopware's
  log (which receives every security event) to an external destination.
* **Extension uploads** (only relevant while runtime extension management is enabled): uploads are refused when they
  contain a `Solu1Guard25/` folder or a root `composer.json` naming the plugin class, but an administrator who
  may upload extensions can always run arbitrary code. Disable runtime extension management in production.
* The concurrency guarantee relies on MySQL/MariaDB named locks on the shared primary database (all instances must use
  the same database server for writes).
* Detailed per-field documentation is English; labels are English and German.
* SSO: tokens are enforced server-side; only password logins are tracked for new-IP alerts.
* Email delivery, scheduled tasks, HTTPS and proxy behaviour depend on the environment.
* A new IP address is a signal, not proof of compromise; no geolocation.
* Leaked-password checks, detection rules, vulnerability checks and every server feature depend on the license
  service; when it is unreachable leaked-password checks fail open and run again later, the malware, server setup,
  web-root file and content checks report a failure (unknown), and probe blocking stops once the stored rules expire (30 days).
* Off-site copies, reports and alerts are processed by solution25 (data sent: see section 14.2). An attacker with
  server access can stop forwarding, but cannot remove what was already copied.
* The scan's malware patterns and the cloud threat check find known threats only; an unknown file is not proof of
  safety. The cloud check receives the fingerprints (not the contents) of new and changed files. The malware check
  sends file paths and checksums, and the content of files the service has not judged yet; the content check sends
  script fragments of shop content (never customer records).
* Automatic acceptance trusts `vendor/composer/installed.json`: whoever can write it (server access) can point a
  package at another GitHub commit, and files matching that commit are accepted.
* **Alert channel secrets**: Slack, Teams and webhook URLs and the webhook secret are stored encrypted with a key derived
  from `APP_SECRET`, hidden from every API and logged only as "set (host)". Rotating `APP_SECRET` makes them unreadable
  (set them again). Whoever has the database and `APP_SECRET` can read them.
* **Script monitoring** sees only the HTML this shop renders; scripts injected later by other scripts, by a CDN or proxy
  in front of the shop, or only for some visitors are not recorded. Pages are sampled at most every 10 minutes.
* **Virtual patches** only cover known vulnerabilities that have a published pattern and stop once the stored rules
  expire; they do not replace updating Shopware and extensions. *Applied on this shop* is the count in the stored
  signed rules; it does not prove that a request reached the shop through the patched path.
* **Off-site activity log**: entries written before the version with confirmed delivery (pending flag) are treated as
  already handled and are not sent again; entries written while the setting is off or the plan lacks the feature are
  never queued. Pending and failed entries are still removed by the audit retention (`auditRetentionDays`), so an
  outage longer than the retention loses the unsent entries. Against a service without per-entry receipts the plugin
  falls back to the highest acknowledged id.
* **File changes**: a file the web server user cannot read is reported as unreadable and the check is incomplete; its
  content is unknown until the permissions are fixed and a complete scan reads it.
* **Administration sessions**: sessions signed in before the plugin version with session tracking are listed only
  after their next token refresh (at most 10 minutes). *Last active* is the last token refresh, not the last click.
  Ending a session ends its tokens; an access token stays usable only if its session cannot be identified (for example
  an access token issued without a refresh token), until it expires (10 minutes).
* **Shop-critical change alerts** see writes made through Shopware's data layer and system configuration. Direct
  database edits, file changes or scripts added by extensions outside the monitored fields are not detected here (the
  scan's file and content checks cover part of that).
* **Administration network allowlist** relies on the client address Shopware sees (`TRUSTED_PROXIES`); integrations
  are deliberately not restricted. Anyone with server access can switch it off.
* IP lockout and bans work on the client address Shopware sees: behind a proxy without `TRUSTED_PROXIES` every client
  shares one address (the scan's *Server setup* check reports this).

## 24. Future improvements

Forwarding audit events to an external SIEM out of the box, WebAuthn/passkeys, signed deployment manifests for the file
snapshot, SSO-aware challenge screen, PHPStan in CI.
