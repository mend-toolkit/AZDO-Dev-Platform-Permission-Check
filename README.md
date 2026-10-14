# Mend Developer Platform: Azure DevOps Permission Check

`check_mend_azdo_permissions.py` checks that an Azure DevOps user, usually the Mend service account, has the permissions the Mend Developer Platform needs. It checks every organization, project and repository the user can see, and lists any place where something is missing.

## What it checks

| Check | Where | Why Mend needs it |
|---|---|---|
| Git Repositories → **Delete or disable repository** (bit 512) | Organization, each project, each repository | Confirms admin access to the repositories |
| Service Hooks → **Delete subscriptions** (bit 4) | Each project | Confirms Mend can create the webhooks |
| **Access level** is Basic or higher, and active | Each organization | A Stakeholder user can't use repositories in private projects, even with the permissions above |

The permissions are checked with the same Azure DevOps API the Mend Developer Platform uses (`permissionevaluationbatch`). The result is the user's **effective** permission, so an explicit Deny from any group is included, even one inherited through an Entra group.

> **Important:** that API checks the permissions of **whoever is signed in**. Run the script signed in as the account you want to check (for example the Mend service account), **not** as an administrator. An administrator would pass every check.

## Requirements

- Python 3.8 or later. No extra packages are needed.
- One of these ways to sign in:
  - **Microsoft Entra ID (recommended):** the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli)
  - **Personal Access Token (PAT)** created by the account being checked

## Option 1: Sign in with Microsoft Entra ID (recommended)

Use this when your Azure DevOps organizations are connected to Microsoft Entra ID. It also works when your organization restricts PATs.

1. Sign in to the Azure CLI **as the account being checked**:

   ```bash
   az login --allow-no-subscriptions
   ```

   If the account can reach more than one tenant, choose one:

   ```bash
   az login --tenant <tenant-id> --allow-no-subscriptions
   ```

2. Run the script:

   ```bash
   # Every organization the account belongs to in this tenant
   python3 check_mend_azdo_permissions.py --entra --all-orgs --csv results.csv

   # Or specific organizations
   python3 check_mend_azdo_permissions.py --entra --org MyOrg --org OtherOrg
   ```

The Azure CLI token lasts about an hour. If it expires, run the script again.

## Option 2: Sign in with a Personal Access Token

1. Sign in to Azure DevOps **as the account being checked**, then create a PAT (User settings → Personal access tokens → New Token):
   - **Organization:** the organization you want to check. Only choose "All accessible organizations" if you want `--all-orgs`; note that Microsoft is retiring PATs that cover all organizations.
   - **Expiration:** short, such as one day. Revoke it after the check.
   - **Scopes** (Custom defined → Show all scopes):
     - Code → Read
     - Project and Team → Read
     - Member Entitlement Management → Read
     - User Profile → Read (only needed for `--all-orgs`)

2. Put the PAT in an environment variable and run the script:

   macOS / Linux:
   ```bash
   export AZDO_PAT=<the PAT>
   python3 check_mend_azdo_permissions.py --org MyOrg --csv results.csv
   ```

   Windows PowerShell:
   ```powershell
   $env:AZDO_PAT = "<the PAT>"
   python check_mend_azdo_permissions.py --org MyOrg --csv results.csv
   ```

The PAT is read from the environment variable only. It is never written to disk or printed.

## Options

| Option | Description |
|---|---|
| `--org NAME` | Organization to check. Repeat it to check several organizations. |
| `--all-orgs` | Check every organization the signed-in account belongs to. |
| `--entra` | Sign in with Microsoft Entra ID through the Azure CLI instead of `AZDO_PAT`. |
| `--csv FILE` | Also write every check, passed or failed, to a CSV file. |

You must give either `--org` or `--all-orgs`.

## Reading the output

For each organization, the script prints who it checked as, the Entra tenant, the access level and a count of results. It then lists only the checks that didn't pass:

```
=== Organization: MyOrg ===
Checked as:   MEND_SVC <mend-svc@example.org>
Entra tenant: 11111111-aaaa-aaaa-aaaa-111111111111
Access level: Basic (active)
Projects visible: 2   Checks: 9   Failed: 2   Unknown: 0

  RESULT   PROJECT   REPOSITORY  CHECK                                   DETAIL
  FAIL     Proj One  repo-b      Git DELETE_REPOSITORY (512)             permission not granted or explicitly denied
  FAIL     Proj Two  (project)   Service Hooks DELETE_SUBSCRIPTIONS (4)  permission not granted or explicitly denied
```

| Result | Meaning |
|---|---|
| `PASS` | The account has what Mend needs here. |
| `FAIL` | Something is missing or denied. See [Fixing failures](#fixing-failures). |
| `UNKNOWN` | The script couldn't read this. Usually the access level, because the account isn't allowed to view user entitlements. Ask an organization administrator to check the account under Organization Settings → Users. |

The CSV file has one row per check: `org, project, repo, check, result, detail, token`. The `token` column is the Azure DevOps security token that was checked, which helps when looking at the permission in Azure DevOps.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every check passed. |
| `1` | At least one check failed. |
| `2` | Usage error, sign-in problem, or an organization couldn't be checked. |

## Fixing failures

- **Git "Delete or disable repository" fails:** go to Project Settings → Repositories → Security (or a single repository's Security tab) and search for the account to see where the permission comes from. **An explicit Deny overrides an Allow.** A common cause is the account being in both **Project Administrators** and **Contributors**, with Contributors denying this permission. Either remove the account from Contributors or override the permission for the account. If the membership comes through an Entra group, change that group's membership in Entra.
- **Service Hooks "Delete subscriptions" fails:** grant it through Project Settings → Permissions. Project Administrators have it by default.
- **Access level fails:** set the account to **Basic** in Organization Settings → Users, and make sure its status is active.
- **After changes in Entra,** sign in to Azure DevOps once as the account so it picks up the changes. Permission changes can take up to 5 minutes to show in the Mend Developer Platform.

## Multiple Entra tenants

Each Azure DevOps organization is connected to one Entra tenant. In each tenant the service account is a separate identity, so:

- `--all-orgs` only finds organizations in the tenant you signed in to, plus any organizations not connected to Entra ID that the account belongs to.
- Run the script once per tenant (`az login --tenant <tenant-id> --allow-no-subscriptions`, then the script) and combine the CSV files.
- If an organization fails and is in a different tenant, the script says so.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `--entra needs the Azure CLI (az) on PATH` | Install the Azure CLI, or use a PAT. |
| `Azure CLI could not get a token` | Run `az login --allow-no-subscriptions` as the account being checked. |
| `AADSTS…` error during `az login` | An Entra Conditional Access or consent policy is blocking sign-in. Ask your identity team. |
| `Non-JSON response … are the credentials valid?` | The PAT is wrong, expired, or doesn't cover this organization. |
| `HTTP 401` / `HTTP 403` | The account isn't a member of the organization, the PAT is missing a scope, or (with a PAT) the organization only allows PATs from certain IP addresses. |
| `Could not list organizations` | Use `--org` with the organization names instead of `--all-orgs`. |
| An expected organization isn't checked | See [An organization is missing from `--all-orgs`](#an-organization-is-missing-from---all-orgs). |
| Access level shows `FAIL` with `(disabled)` | The account's access to that organization is disabled. See step 2 below. |

### An organization is missing from `--all-orgs`

`--all-orgs` only lists organizations where the account is an **active** member. An organization can still appear in the account's organization list in the browser while its access is disabled. To find the cause:

1. **Check the organization directly.** Run the script with `--org <OrgName>`:
   - If the access level check shows `FAIL` with `(disabled)`, go to step 2.
   - If it fails with `HTTP 401` or a "different Entra tenant" message, go to step 3.

2. **Check whether the account's access is disabled.** In that organization, go to Organization Settings → Users and find the account. If its status is **Disabled**:
   - Select the account → **Change access level** → **Basic** → Save. Its status should change to active.
   - If Basic can't be assigned, check Organization Settings → Billing. Each organization includes 5 free Basic users, and more need billing set up.
   - Wait a few minutes, then run the script again.

3. **Check that the right account was added.** Under Organization Settings → Users, check that the account listed is the same one you sign in with. The same email address can belong to a separate account in another tenant, or to a personal Microsoft account. If it's the wrong account, remove it and add it again, then sign in to the organization once with your work account.

4. **Check whether the user has never signed in.** If the account was invited but has never opened the organization, sign in once at `https://dev.azure.com/<OrgName>`, then run the script again.

To be sure no organization is skipped, pass your full list of organizations with `--org` instead of relying on `--all-orgs`.
