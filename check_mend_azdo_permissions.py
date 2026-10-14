#!/usr/bin/env python3
"""
Mend Developer Platform - Azure DevOps permission check.

Checks that an Azure DevOps user (e.g. the Mend service account) has the
permissions the Mend Developer Platform requires, in every project and
repository the user can see. Lists any place where they are missing.

Mend checks two permissions with the Azure DevOps
"permissionevaluationbatch" API (the same check this script performs):

  * Git Repositories namespace   2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87
        bit 512  DELETE_REPOSITORY   -> confirms admin access
  * Service Hooks namespace      cb594ebe-87dd-4fc9-ac2c-6a10a4c92046
        bit 4    DELETE_SUBSCRIPTIONS -> confirms Mend can create webhooks

The script also checks the user's access level in each organization. A
Stakeholder user cannot use repositories in private projects, even when the
permissions above are granted.

permissionevaluationbatch evaluates the identity that makes the call, so the
script MUST be run as the user being checked (e.g. the Mend service account), not as an
administrator. Two ways to sign in:

  1. Personal Access Token (PAT) created by the user being checked:
       export AZDO_PAT=<service user PAT>
     Scopes needed:
       * Code (Read)
       * Project and Team (Read)
       * Member Entitlement Management (Read)   - access level check
       * For --all-orgs only: create the PAT for "All accessible
         organizations" and add User Profile (Read)

  2. Microsoft Entra ID token from the Azure CLI (use when PATs are
     restricted by organization policy or IP Conditional Access):
       az login --allow-no-subscriptions     (sign in as the user being checked)
       python3 check_mend_azdo_permissions.py --entra ...

Each organization belongs to one Entra tenant. Organizations in another
tenant need a separate run signed in as that tenant's identity.

Usage:
  python3 check_mend_azdo_permissions.py --org MyOrg [--org OtherOrg ...]
  python3 check_mend_azdo_permissions.py --all-orgs --csv results.csv
  python3 check_mend_azdo_permissions.py --entra --org MyOrg

Exits 0 when every check passes, 1 when any check fails,
2 on a usage or connection error.

Requires Python 3.8+, standard library only (plus the Azure CLI for --entra).
"""

import argparse
import base64
import csv
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

API_VERSION = "7.1"
EVAL_API_VERSION = "7.1-preview.1"
BASE_URL = os.environ.get("AZDO_BASE_URL", "https://dev.azure.com")
VSSPS_URL = os.environ.get("AZDO_VSSPS_URL", "https://app.vssps.visualstudio.com")
VSAEX_URL = os.environ.get("AZDO_VSAEX_URL", "https://vsaex.dev.azure.com")

# Entra application ID of Azure DevOps, used to request a token from the Azure CLI.
AZDO_RESOURCE_ID = "499b84ac-1321-427f-aa17-267ca6975798"
NO_TENANT = "00000000-0000-0000-0000-000000000000"

GIT_NAMESPACE = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"
SERVICE_HOOKS_NAMESPACE = "cb594ebe-87dd-4fc9-ac2c-6a10a4c92046"
DELETE_REPOSITORY = 512
DELETE_SUBSCRIPTIONS = 4

EVAL_BATCH_SIZE = 100


class AzdoClient:
    def __init__(self, auth_header):
        self.headers = {
            "Authorization": auth_header,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def request(self, url, body=None):
        """Returns (parsed JSON, response headers)."""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers,
                                     method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode()
                if "json" not in resp.headers.get("Content-Type", ""):
                    # Azure DevOps answers a bad PAT with a sign-in HTML page.
                    raise RuntimeError(f"Non-JSON response from {url} - are the credentials valid?")
                return json.loads(raw), resp.headers
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            raise RuntimeError(f"HTTP {e.code} from {url}: {detail}") from None
        except urllib.error.URLError as e:
            raise RuntimeError(f"Could not connect to {url}: {e.reason}") from None

    def get_paged(self, url):
        """Follows x-ms-continuationtoken paging and returns all 'value' items."""
        items, token = [], None
        while True:
            page_url = url
            if token:
                page_url += "&continuationToken=" + urllib.parse.quote(token)
            data, headers = self.request(page_url)
            items.extend(data.get("value", []))
            token = headers.get("x-ms-continuationtoken")
            if not token:
                return items

    def list_orgs(self):
        profile, _ = self.request(f"{VSSPS_URL}/_apis/profile/profiles/me?api-version={API_VERSION}")
        data, _ = self.request(
            f"{VSSPS_URL}/_apis/accounts?memberId={profile['id']}&api-version={API_VERSION}")
        return sorted(a["accountName"] for a in data.get("value", []))

    def whoami(self, org):
        """Returns (user id, display name, sign-in name) of the signed-in user in this org."""
        data, _ = self.request(f"{BASE_URL}/{org}/_apis/connectionData")
        user = data["authenticatedUser"]
        account = user.get("properties", {}).get("Account", {}).get("$value", "")
        return user["id"], user.get("providerDisplayName", ""), account

    def access_level(self, user_id, org):
        data, _ = self.request(
            f"{VSAEX_URL}/{org}/_apis/userentitlements/{user_id}?api-version={API_VERSION}")
        return data.get("accessLevel", {})

    def list_projects(self, org):
        return self.get_paged(
            f"{BASE_URL}/{org}/_apis/projects?$top=500&api-version={API_VERSION}")

    def list_repos(self, org, project_id):
        data, _ = self.request(
            f"{BASE_URL}/{org}/{project_id}/_apis/git/repositories?api-version={API_VERSION}")
        return data.get("value", [])

    def evaluate(self, org, evaluations):
        """Evaluates permissions for the signed-in user. Returns one bool per evaluation."""
        results = []
        url = f"{BASE_URL}/{org}/_apis/security/permissionevaluationbatch?api-version={EVAL_API_VERSION}"
        for i in range(0, len(evaluations), EVAL_BATCH_SIZE):
            chunk = evaluations[i:i + EVAL_BATCH_SIZE]
            body = {"alwaysAllowAdministrators": False, "evaluations": chunk}
            data, _ = self.request(url, body)
            results.extend(bool(e.get("value")) for e in data.get("evaluations", []))
        return results


def org_tenant(org):
    """Returns the Entra tenant ID an organization is connected to, or None.

    Azure DevOps names the tenant in the X-VSS-ResourceTenant header of an
    unauthenticated request.
    """
    req = urllib.request.Request(f"{BASE_URL}/{org}/_apis/connectionData")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            tenant = resp.headers.get("X-VSS-ResourceTenant")
    except urllib.error.HTTPError as e:
        tenant = e.headers.get("X-VSS-ResourceTenant")
    except urllib.error.URLError:
        return None
    if not tenant:
        return None
    # The header can list several tenants; the first is the connected one.
    tenant = tenant.split(",")[0].strip()
    return None if tenant == NO_TENANT else tenant


def entra_auth():
    """Gets an Azure DevOps token from the Azure CLI. Returns (auth header, claims)."""
    az = shutil.which("az")
    if not az:
        raise RuntimeError("--entra needs the Azure CLI (az) on PATH.")
    proc = subprocess.run(
        [az, "account", "get-access-token", "--resource", AZDO_RESOURCE_ID,
         "--query", "accessToken", "-o", "tsv"],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("Azure CLI could not get a token. Run 'az login --allow-no-subscriptions' "
                           f"as the user being checked.\n{proc.stderr.strip()}")
    token = proc.stdout.strip()
    return f"Bearer {token}", jwt_claims(token)


def jwt_claims(token):
    """Decodes the payload of a JWT without verifying it (display only)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError):
        return {}


def access_level_check(client, org, user_id):
    check = {"org": org, "project": "(organization)", "repo": "-",
             "check": "Access level Basic or higher", "token": "userentitlements"}
    try:
        level = client.access_level(user_id, org)
    except RuntimeError as e:
        check["result"] = "UNKNOWN"
        check["detail"] = ("could not read access level (needs Member Entitlement Management "
                           f"(Read) scope, or ask an org admin to check) - {e}")[:300]
        return check
    name = level.get("licenseDisplayName") or level.get("accountLicenseType") or "unknown"
    status = level.get("status", "unknown")
    stakeholder = level.get("accountLicenseType", "").lower() in ("stakeholder", "none")
    has_vs_subscription = level.get("msdnLicenseType", "none").lower() not in ("none", "")
    check["detail"] = f"{name} ({status})"
    if status.lower() != "active":
        check["result"] = "FAIL"
    elif stakeholder and not has_vs_subscription:
        check["result"] = "FAIL"
    else:
        check["result"] = "PASS"
    return check


def build_checks(org, projects, client):
    """Returns a list of permission check dicts, each with an 'evaluation' payload."""
    checks = [{
        "org": org, "project": "(organization)", "repo": "(all repositories)",
        "check": "Git DELETE_REPOSITORY (512)",
        "evaluation": {"securityNamespaceId": GIT_NAMESPACE, "token": "repoV2",
                       "permissions": DELETE_REPOSITORY},
    }]
    for project in projects:
        pid, pname = project["id"], project["name"]
        checks.append({
            "org": org, "project": pname, "repo": "(project)",
            "check": "Service Hooks DELETE_SUBSCRIPTIONS (4)",
            "evaluation": {"securityNamespaceId": SERVICE_HOOKS_NAMESPACE,
                           "token": f"PublisherSecurity/{pid}",
                           "permissions": DELETE_SUBSCRIPTIONS},
        })
        checks.append({
            "org": org, "project": pname, "repo": "(all repositories)",
            "check": "Git DELETE_REPOSITORY (512)",
            "evaluation": {"securityNamespaceId": GIT_NAMESPACE, "token": f"repoV2/{pid}",
                           "permissions": DELETE_REPOSITORY},
        })
        for repo in client.list_repos(org, pid):
            name = repo["name"] + (" [disabled]" if repo.get("isDisabled") else "")
            checks.append({
                "org": org, "project": pname, "repo": name,
                "check": "Git DELETE_REPOSITORY (512)",
                "evaluation": {"securityNamespaceId": GIT_NAMESPACE,
                               "token": f"repoV2/{pid}/{repo['id']}",
                               "permissions": DELETE_REPOSITORY},
            })
    return checks


def check_org(client, org):
    """Returns (info dict, projects, checks) for one organization."""
    user_id, display_name, sign_in = client.whoami(org)
    info = {"tenant": org_tenant(org), "user": display_name, "sign_in": sign_in}

    projects = client.list_projects(org)
    checks = build_checks(org, projects, client)
    results = client.evaluate(org, [c["evaluation"] for c in checks])
    for check, allowed in zip(checks, results):
        check["result"] = "PASS" if allowed else "FAIL"
        check["token"] = check.pop("evaluation")["token"]
        check["detail"] = "" if allowed else "permission not granted or explicitly denied"
    return info, projects, [access_level_check(client, org, user_id)] + checks


def print_report(org, info, projects, checks):
    problems = [c for c in checks if c["result"] != "PASS"]
    tenant = info["tenant"] or "not connected to Entra ID (or unknown)"
    print(f"\n=== Organization: {org} ===")
    print(f"Checked as:   {info['user']} <{info['sign_in']}>")
    print(f"Entra tenant: {tenant}")
    print(f"Access level: {checks[0]['detail'].split(' - ')[0]}")
    print(f"Projects visible: {len(projects)}   Checks: {len(checks)}   "
          f"Failed: {sum(c['result'] == 'FAIL' for c in checks)}   "
          f"Unknown: {sum(c['result'] == 'UNKNOWN' for c in checks)}")
    if not problems:
        print("All required Mend permissions are present.")
        return
    width_p = max(len(c["project"]) for c in problems)
    width_r = max(len(c["repo"]) for c in problems)
    width_c = max(len(c["check"]) for c in problems)
    print(f"\n  {'RESULT':<7}  {'PROJECT':<{width_p}}  {'REPOSITORY':<{width_r}}  "
          f"{'CHECK':<{width_c}}  DETAIL")
    for c in problems:
        print(f"  {c['result']:<7}  {c['project']:<{width_p}}  {c['repo']:<{width_r}}  "
              f"{c['check']:<{width_c}}  {c['detail']}")


def main():
    parser = argparse.ArgumentParser(
        description="Check an Azure DevOps user has the permissions the Mend Developer Platform needs.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--org", action="append", help="Azure DevOps organization name (repeatable)")
    target.add_argument("--all-orgs", action="store_true",
                        help="Check every organization the signed-in user is a member of")
    parser.add_argument("--entra", action="store_true",
                        help="Sign in with a Microsoft Entra ID token from the Azure CLI instead of AZDO_PAT")
    parser.add_argument("--csv", help="Also write every check result to this CSV file")
    args = parser.parse_args()

    signed_in_tenant = None
    if args.entra:
        try:
            auth_header, claims = entra_auth()
        except RuntimeError as e:
            print(e, file=sys.stderr)
            return 2
        signed_in_tenant = claims.get("tid")
        print(f"Signed in with Entra ID as {claims.get('upn') or claims.get('unique_name', 'unknown')} "
              f"(tenant {claims.get('tid', 'unknown')})")
    else:
        pat = os.environ.get("AZDO_PAT")
        if not pat:
            print("Set the AZDO_PAT environment variable to the PAT of the user being checked, "
                  "or use --entra.", file=sys.stderr)
            return 2
        auth_header = "Basic " + base64.b64encode(f":{pat}".encode()).decode()
    client = AzdoClient(auth_header)

    try:
        orgs = client.list_orgs() if args.all_orgs else args.org
    except RuntimeError as e:
        print(f"Could not list organizations: {e}", file=sys.stderr)
        return 2
    if args.all_orgs:
        print("Organizations in other Entra tenants are not listed; run again signed in to each tenant.")

    all_checks, errors, tenants = [], [], {}
    for org in orgs:
        try:
            info, projects, checks = check_org(client, org)
        except RuntimeError as e:
            errors.append(org)
            print(f"\n=== Organization: {org} ===\nERROR: {e}", file=sys.stderr)
            tenant = org_tenant(org)
            known = set(tenants) | ({signed_in_tenant} if signed_in_tenant else set())
            if tenant and known and tenant not in known:
                print(f"This organization is in Entra tenant {tenant}, not the tenant used for "
                      "the other organizations. Run again signed in as the user's identity in "
                      "that tenant.", file=sys.stderr)
            continue
        print_report(org, info, projects, checks)
        tenants.setdefault(info["tenant"] or "none/unknown", []).append(org)
        all_checks.extend(checks)

    failed = sum(c["result"] == "FAIL" for c in all_checks)
    unknown = sum(c["result"] == "UNKNOWN" for c in all_checks)
    print(f"\nSummary: {len(orgs)} organization(s), {len(all_checks)} checks, "
          f"{failed} failed, {unknown} unknown, {len(errors)} organization error(s).")
    if len(tenants) > 1:
        print("\nOrganizations span more than one Entra tenant. The service user is a separate "
              "identity in each tenant:")
        for tenant, tenant_orgs in tenants.items():
            print(f"  {tenant}: {', '.join(tenant_orgs)}")
    if failed:
        print("\nTo fix:"
              "\n- Permissions: grant the user the missing permission at the level shown (Project"
              "\n  Settings -> Repositories -> Security, or Project Settings -> Permissions for service"
              "\n  hooks). An explicit Deny, for example one inherited from the Contributors group,"
              "\n  overrides an Allow from Project Administrators. If the user is in Contributors through"
              "\n  an Entra group, change that Entra group's membership."
              "\n- Access level: set the user to Basic (Organization Settings -> Users)."
              "\n- After changes in Entra, sign in to Azure DevOps as the user so it picks them up."
              "\n  Changes can take up to 5 minutes to show in the Mend Developer Platform.")

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=["org", "project", "repo", "check", "result", "detail", "token"])
            writer.writeheader()
            writer.writerows(all_checks)
        print(f"Wrote {len(all_checks)} rows to {args.csv}")

    if errors:
        return 2
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
