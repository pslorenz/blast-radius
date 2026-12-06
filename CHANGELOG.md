# Changelog

Each release's section is copied into its GitHub release notes. If you compare a
report against one made with an earlier version, read "Verdicts that may change"
first: a different verdict can come from the tool, not from your tenant.

## v0.10.0 (2026-12-06) · knowledge base 2026.12.06

### Verdicts that may change

- **Delegated permissions are no longer scored as application permissions.** A
  delegated grant acts as the signed-in user, so a Global-Admin-capable delegated
  permission (for example `RoleManagement.ReadWrite.Directory` granted through
  `oauth2PermissionGrants`) is now **conditional**, not direct. In whole-tenant mode,
  delegated grants no longer plant credentials, self-escalate or write groups, so an
  app that reached Global Admin only through a delegated grant now shows conditional.
  The verdict says when this happened and why.
- **Single-app mode scores a permission with no stated type as application** (the
  worst case) and says so beside the verdict. Set the type on each chip, or paste the
  enterprise app's Permissions list from the Entra portal, which carries the type.
- No escalation classification changed. The 24 new permissions are all "no known path".

### New

- **Teams coverage.** 24 permissions added, GUIDs from the Microsoft Graph permissions
  reference: tenant-wide chat read and membership, `Channel.Delete.All`, the three
  `TeamsAppInstallation.ReadWriteAndConsentFor*` permissions, `AppCatalog.ReadWrite.All`,
  plus `Sites.Read.All`, `Group.Read.All`, basic Teams and directory reads and the
  `profile`/`email` sign-in scopes.
- **Unscored permissions are named.** Pasted permission names the knowledge base
  doesn't know are listed under the selection, and the verdict says it is a floor.
  Whole-tenant mode names them per app (it used to give only a count, which also
  miscounted permissions granted as both application and delegated) and in the report.
- **Dangerous combinations.** Four capabilities no single permission gives: planting a
  Teams app that outlives this one, planting an account in conversations, wiping content
  and its containers, and reading a mail thread then replying in it. Shown beside the
  verdict, never changing it; ones that need a delegated token say so.
- **Refresh tokens.** `offline_access` is called out with the delegated scopes the token
  carries, a control for onboarding with a dedicated account, and a vendor question.
- **Controls and vendor questions follow the grant.** Ones that don't apply (for example
  Exchange RBAC for Applications with no mail permission) are hidden, and a note lists
  what was left out. New Teams, membership, restore and payment-verification controls.
- New preset: Teams-integrated helpdesk app.

### Ranking

- Whole-tenant risk scores add weight for combinations and refresh tokens carrying
  delegated scopes, so the app order can shift. Verdicts don't depend on it.

## v0.9.2 (2026-11-11) · knowledge base 2026.11.11b

### Verdicts that may change

- **New Tier-0 permissions and roles.** 31 permissions and 21 roles were added
  after a full re-sync with azure-tiering. Apps that showed "no known path" because
  a permission was missing from the knowledge base can now show a path. The ones
  most likely to matter: `UserAuthMethod-TAP.ReadWrite.All`,
  `UserAuthMethod-Phone.ReadWrite.All` and `DelegatedAdminRelationship.ReadWrite.All`
  (direct), and Conditional Access Administrator and Tenant Governance Administrator
  (direct).
- **Lockout is now its own verdict.** `Policy.ReadWrite.ConditionalAccess`,
  `User.DeleteRestore.All`, `User.EnableDisableAccount.All`,
  `SignInIdentifier.ReadWrite.All`, Conditional Access Administrator and Security
  Administrator can lock every account out of the tenant (a ransom vector) but don't
  confer Global Admin's privileges. They show as "Lockout" and are counted apart from
  "can reach Global Admin". An app that can backdoor a lockout-only app inherits the
  lockout, not Global Admin.
- **Self-escalating permissions are direct in every mode.**
  `AppRoleAssignment.ReadWrite.All`, `Policy.ReadWrite.PermissionGrant` and
  `PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole` can grant themselves a
  Global-Admin-capable permission with nothing else in the tenant. The single-app
  check previously said "conditional" for these.
- **Lowered to conditional, matching azure-tiering:** Application Administrator,
  Cloud Application Administrator, Hybrid Identity Administrator, Intune
  Administrator, `UserAuthMethod-HardwareOATH.ReadWrite.All`,
  `UserAuthMethod-QR.ReadWrite.All`. Whole-tenant mode still shows Global Admin when
  the export proves the chain (for example, an Application Administrator and a
  privileged app to backdoor).
- **Directory Synchronization Accounts no longer counts as able to plant app
  credentials**, so it no longer produces "confirmed via chain" paths.
- **Partner Tier1 Support and Hybrid Identity Administrator now count as able to
  plant app credentials**, matching their published attack paths.
- **Corrected explanations:** Groups, User, Helpdesk, Exchange and SharePoint
  Administrator. A password reset alone doesn't get past MFA, and Groups
  Administrator can't touch role-assignable groups.

### Safety

- Names and IDs from an export are escaped once, everywhere they're rendered. A
  crafted export could previously run script through an app ID or tenant ID.
- The page's Content Security Policy allows only the page's own scripts (by hash),
  so injected markup can't run even if escaping fails. Exported reports allow no
  script at all; print them with Ctrl+P (⌘P).
- An export without `tenantId` now says the cross-tenant credential checks did not
  run, instead of reporting 0.

### Releases and verification

- Releases are built by CI and carry `SHA256SUMS` plus a signed build-provenance
  attestation: `gh attestation verify blast-radius-local.html --repo pslorenz/blast-radius`.
- CI runs engine, hostile-input and headless-browser tests on every change.
- The knowledge base is checked against azure-tiering snapshots
  (`scripts/sync_azure_tiering.py`).

### Fixes

- Unescaped and double-escaped text in results and reports (for example a
  credential named `Bob's key` showed as `Bob&#39;s key`).
- The partner fixture test depended on the wall clock and started failing on
  2026-11-01.

## v0.9.1 · knowledge base 2026.10.22b

- PIM-eligible role-assignable groups modeled as a gated path.
- App registration owners exported; service-principal owners treated as backdoor
  edges.
- Windows PowerShell 5.1 credential dates (`/Date(ms)/`) parsed; they previously
  disabled every time-based flag.
- Delegated grants (`oauth2PermissionGrants`) read from the export.
- Credentials on Microsoft first-party service principals get their own flag.
- Unverified incident details removed from knowledge-base entries.

## v0.9.0 · knowledge base 2026.10.22

- Cross-tenant credential detection (the ConnectWise/SkyKick persistence pattern),
  with a reviewed allowlist.
- PIM-eligible Global Admin as a distinct, gated verdict.
- Ownership paths (human and service-principal owners).
- Credential source (app registration or service principal) and a "changed since"
  filter.
