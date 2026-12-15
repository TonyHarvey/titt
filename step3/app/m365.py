"""Microsoft 365 / Entra ID checks through Microsoft Graph (read-only app registration). Hub 2.15.0.

Per customer, saved on Customer > Security > Microsoft 365 (STATE_DIR/m365.json, 600): tenant ID, client (app) ID,
client secret, secret expiry date. Application permissions needed (admin consent):
  Organization.Read.All, User.Read.All, UserAuthenticationMethod.Read.All, MailboxSettings.Read,
  RoleManagement.Read.Directory, AuditLog.Read.All, IdentityRiskyUser.Read.All (P2 only, optional)

Checks (m365-check.timer, every 2 hours; results cached in m365-results.json; new problems emailed once):
  * Entra Connect sync stopped (last sync > 3 h)          critical
  * Inbox rule forwarding mail outside the company          critical (classic sign of a hacked mailbox)
  * Risky users (Entra ID P2 only)                          critical
  * Admins without MFA                                      critical
  * Users without MFA                                       warning
  * More Global Administrators than needed (> 4)            warning
  * Unused licences / licences on disabled accounts         info (money)
  * App secret expiring within 30 days                      warning
Nothing is sent to the AI.

python m365.py [--customer bwl] [--print]
"""
import argparse
import logging
import os
import time
from datetime import datetime, timezone

import requests

import cloudwatch as CW

GRAPH = "https://graph.microsoft.com/v1.0"
SETTINGS = "m365.json"
RESULTS = "m365-results.json"
SEEN = "m365-seen.json"
SYNC_MAX_HOURS = 3
MAX_GLOBAL_ADMINS = 4
log = logging.getLogger("m365")
# authentication method types that count as MFA
MFA_TYPES = ("microsoftAuthenticator", "phoneAuthentication", "fido2", "softwareOath", "windowsHelloForBusiness",
             "temporaryAccessPass", "platformCredential", "x509Certificate")


class M365Error(Exception):
    pass



# Microsoft's licence codes (skuPartNumber) -> the names on the Microsoft 365 admin centre's billing page.
# Unknown codes fall back to the code with spaces (see licence_name).
SKU_NAMES = {
    "O365_BUSINESS_ESSENTIALS": "Microsoft 365 Business Basic",
    "O365_BUSINESS_PREMIUM": "Microsoft 365 Business Standard",
    "SPB": "Microsoft 365 Business Premium",
    "O365_BUSINESS": "Microsoft 365 Apps for business",
    "SMB_APPS": "Microsoft 365 Apps for business",
    "OFFICESUBSCRIPTION": "Microsoft 365 Apps for enterprise",
    "STANDARDPACK": "Office 365 E1",
    "ENTERPRISEPACK": "Office 365 E3",
    "ENTERPRISEPREMIUM": "Office 365 E5",
    "DESKLESSPACK": "Office 365 F3",
    "SPE_E3": "Microsoft 365 E3",
    "SPE_E5": "Microsoft 365 E5",
    "SPE_F1": "Microsoft 365 F3",
    "M365_F1": "Microsoft 365 F1",
    "EXCHANGESTANDARD": "Exchange Online (Plan 1)",
    "EXCHANGEENTERPRISE": "Exchange Online (Plan 2)",
    "EXCHANGEDESKLESS": "Exchange Online Kiosk",
    "EXCHANGEESSENTIALS": "Exchange Online Essentials",
    "EXCHANGEARCHIVE_ADDON": "Exchange Online Archiving",
    "MCOMEETADV": "Microsoft 365 Audio Conferencing",
    "MCOEV": "Microsoft Teams Phone Standard",
    "MCOPSTN1": "Microsoft 365 Domestic Calling Plan",
    "MCOPSTN2": "Microsoft 365 Domestic and International Calling Plan",
    "MCOPSTNC": "Communications Credits",
    "PHONESYSTEM_VIRTUALUSER": "Microsoft Teams Phone Resource Account",
    "MCOCAP": "Microsoft Teams Shared Devices",
    "Microsoft_Teams_Premium": "Microsoft Teams Premium",
    "Microsoft_Teams_Enterprise_New": "Microsoft Teams Enterprise",
    "TEAMS_EXPLORATORY": "Microsoft Teams Exploratory",
    "Microsoft_Teams_Exploratory_Dept": "Microsoft Teams Exploratory",
    "Microsoft_365_Copilot": "Microsoft 365 Copilot",
    "POWER_BI_PRO": "Power BI Pro",
    "POWER_BI_STANDARD": "Power BI (free)",
    "FLOW_FREE": "Power Automate Free",
    "PROJECTPROFESSIONAL": "Project Plan 3",
    "VISIOCLIENT": "Visio Plan 2",
    "VISIOONLINE_PLAN1": "Visio Plan 1",
    "EMS": "Enterprise Mobility + Security E3",
    "EMSPREMIUM": "Enterprise Mobility + Security E5",
    "AAD_PREMIUM": "Microsoft Entra ID P1",
    "AAD_PREMIUM_P2": "Microsoft Entra ID P2",
    "INTUNE_A": "Microsoft Intune Plan 1",
    "ATP_ENTERPRISE": "Microsoft Defender for Office 365 (Plan 1)",
    "THREAT_INTELLIGENCE": "Microsoft Defender for Office 365 (Plan 2)",
    "WIN_DEF_ATP": "Microsoft Defender for Endpoint",
    "DEFENDER_ENDPOINT_P1": "Microsoft Defender for Endpoint P1",
    "MDE_SMB": "Microsoft Defender for Business",
    "RIGHTSMANAGEMENT": "Azure Information Protection Plan 1",
    "WIN10_VDA_E3": "Windows 10/11 Enterprise E3",
}


def licence_name(sku):
    """A readable name for a licence code, e.g. O365_BUSINESS_ESSENTIALS -> Microsoft 365 Business Basic."""
    sku = sku or ""
    return SKU_NAMES.get(sku) or SKU_NAMES.get(sku.upper()) or sku.replace("_", " ")

def settings(cust):
    s = CW.load(SETTINGS).get(cust, {})
    return {k: v for k, v in s.items() if k != "secret"} | {"has_secret": bool(s.get("secret"))}


def save_settings(cust, tenant, client_id, secret, expiry, user):
    import re
    guid = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    tenant, client_id, secret, expiry = tenant.strip(), client_id.strip(), secret.strip(), expiry.strip()
    if not re.match(guid, tenant) or not re.match(guid, client_id):
        raise M365Error("Tenant ID and Application (client) ID are both GUIDs like 1a2b3c4d-....")
    if expiry and not re.match(r"^\d{4}-\d{2}-\d{2}$", expiry):
        raise M365Error("Secret expiry: use the date format 2028-12-13.")
    allc = CW.load(SETTINGS)
    old = allc.get(cust, {})
    if not secret and not old.get("secret"):
        raise M365Error("Paste the client secret value (not the secret ID).")
    allc[cust] = {"tenant": tenant, "client_id": client_id, "secret": secret or old["secret"],
                  "expiry": expiry or old.get("expiry", ""), "saved_by": user, "saved_at": time.time()}
    CW.save(SETTINGS, allc, secret=True)
    return "Saved. Press Check now to test it."


class Graph:
    def __init__(self, cust):
        s = CW.load(SETTINGS).get(cust)
        if not s or not s.get("secret"):
            raise M365Error("Microsoft 365 isn't set up for this customer yet.")
        r = requests.post(f"https://login.microsoftonline.com/{s['tenant']}/oauth2/v2.0/token", timeout=20,
                          data={"grant_type": "client_credentials", "client_id": s["client_id"],
                                "client_secret": s["secret"], "scope": "https://graph.microsoft.com/.default"})
        if r.status_code != 200:
            err = (r.json() if r.headers.get("content-type", "").startswith("application/json") else {}).get("error_description", r.text)
            raise M365Error(f"Microsoft sign-in failed: {str(err).splitlines()[0][:200]}")
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}", "ConsistencyLevel": "eventual"}
        self.s = s

    def get(self, path, params=None, all_pages=True):
        url = path if path.startswith("http") else GRAPH + path
        out = []
        while url:
            r = requests.get(url, headers=self.h, params=params, timeout=30)
            if r.status_code == 429:
                time.sleep(int(r.headers.get("Retry-After", "5")))
                continue
            if r.status_code >= 400:
                try:
                    e = r.json().get("error", {})
                except ValueError:
                    e = {}
                raise M365Error(f"{r.status_code} {e.get('code', '')}: {e.get('message', r.text)[:200]}")
            j = r.json()
            if "value" not in j:
                return j
            out += j["value"]
            url, params = (j.get("@odata.nextLink") if all_pages else None), None
        return out


def _f(key, severity, title, detail=""):
    return {"key": key, "severity": severity, "title": title, "detail": detail}


def run_checks(cust):
    g = Graph(cust)
    findings, info, notes = [], {}, []
    # tenant + Entra Connect
    org = g.get("/organization", {"$select": "displayName,onPremisesSyncEnabled,onPremisesLastSyncDateTime,verifiedDomains"})
    org = org[0] if isinstance(org, list) and org else {}
    info["tenant"] = org.get("displayName", "")
    domains = {d["name"].lower() for d in org.get("verifiedDomains", [])}
    if org.get("onPremisesSyncEnabled"):
        last = org.get("onPremisesLastSyncDateTime")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(last.replace("Z", "+00:00"))).total_seconds() / 3600 if last else 999
        info["sync"] = {"last": last, "hours": round(age, 1)}
        if age > SYNC_MAX_HOURS:
            findings.append(_f("sync", "critical", f"Entra Connect hasn't synced for {int(age)} hours",
                               "Password changes, new users and leavers aren't reaching Microsoft 365. On the server running "
                               "Entra Connect (BWLDC001): check the 'Microsoft Azure AD Sync' (ADSync) service is running, then "
                               "run Start-ADSyncSyncCycle -PolicyType Delta in PowerShell."))
    # users
    users = g.get("/users", {"$select": "id,displayName,userPrincipalName,accountEnabled,assignedLicenses,userType",
                             "$top": "999"})
    members = [u for u in users if u.get("userType") != "Guest"]
    enabled = [u for u in members if u.get("accountEnabled")]
    info["users"] = {"total": len(members), "enabled": len(enabled), "guests": len(users) - len(members)}
    # admins
    admins, globals_ = {}, []
    try:
        for role in g.get("/directoryRoles", {"$expand": "members($select=id,userPrincipalName,displayName)"}):
            for m in role.get("members", []):
                if m.get("userPrincipalName"):
                    admins.setdefault(m["id"], (m["userPrincipalName"], []))[1].append(role.get("displayName", ""))
                    if role.get("displayName") == "Global Administrator":
                        globals_.append(m["userPrincipalName"])
    except M365Error as e:
        notes.append(f"Admin roles not checked ({e}). Add RoleManagement.Read.Directory.")
    info["global_admins"] = sorted(globals_)
    if len(globals_) > MAX_GLOBAL_ADMINS:
        findings.append(_f("globals", "warning", f"{len(globals_)} Global Administrators",
                           "Microsoft recommends 2 to 4. Fewer admins = fewer accounts that can take over everything: "
                           + ", ".join(sorted(globals_))))
    # MFA
    nomfa = []
    try:
        reg = g.get("/reports/authenticationMethods/userRegistrationDetails",
                    {"$select": "userPrincipalName,isMfaRegistered,isAdmin,id"})
        en_ids = {u["id"] for u in enabled}
        nomfa = [r["userPrincipalName"] for r in reg if r.get("id") in en_ids and not r.get("isMfaRegistered")]
        info["mfa_source"] = "registration report"
    except M365Error:
        # no Entra ID P1: ask each enabled user's methods instead (fine for small tenants)
        for u in enabled[:300]:
            try:
                meths = g.get(f"/users/{u['id']}/authentication/methods")
            except M365Error as e:
                notes.append(f"MFA not checked ({e}). Add UserAuthenticationMethod.Read.All.")
                nomfa = None
                break
            kinds = [m.get("@odata.type", "").split(".")[-1].replace("AuthenticationMethod", "") for m in meths]
            if not any(k in MFA_TYPES for k in kinds):
                nomfa.append(u["userPrincipalName"])
        info["mfa_source"] = "per user"
    if nomfa is not None:
        info["no_mfa"] = sorted(nomfa)
        admin_upns = {v[0] for v in admins.values()}
        a_nomfa = sorted(u for u in nomfa if u in admin_upns)
        u_nomfa = sorted(u for u in nomfa if u not in admin_upns and not u.lower().startswith(("sync_", "on-premises")))
        if a_nomfa:
            findings.append(_f("admin-nomfa:" + ",".join(a_nomfa), "critical", f"{len(a_nomfa)} admin account(s) without MFA",
                               ", ".join(a_nomfa) + ". An admin without MFA is the easiest way into the whole tenant: register "
                               "the Authenticator app at https://aka.ms/mfasetup."))
        if u_nomfa:
            findings.append(_f("nomfa:" + ",".join(u_nomfa), "warning", f"{len(u_nomfa)} user(s) without MFA",
                               ", ".join(u_nomfa[:15]) + (" ..." if len(u_nomfa) > 15 else "")
                               + ". Ask them to set it up at https://aka.ms/mfasetup, or turn on Security defaults / a "
                               "Conditional Access policy requiring MFA."))
    # forwarding inbox rules
    fwd, rules_checked = [], 0
    for u in [u for u in enabled if u.get("assignedLicenses")][:300]:
        try:
            rules = g.get(f"/users/{u['id']}/mailFolders/inbox/messageRules")
        except M365Error as e:
            if "403" in str(e) and not rules_checked:
                notes.append(f"Inbox rules not checked ({e}). Add MailboxSettings.Read.")
                break
            continue
        rules_checked += 1
        for r in rules:
            if not r.get("isEnabled", True):
                continue
            a = r.get("actions") or {}
            tos = [x.get("emailAddress", {}).get("address", "") for k in ("forwardTo", "redirectTo", "forwardAsAttachmentTo")
                   for x in (a.get(k) or [])]
            ext = sorted({t for t in tos if t and t.split("@")[-1].lower() not in domains})
            if ext:
                fwd.append((u["userPrincipalName"], r.get("displayName", ""), ext))
    info["mailboxes_checked"] = rules_checked
    for upn, rname, ext in fwd:
        findings.append(_f(f"fwd:{upn}:{','.join(ext)}", "critical", f"{upn} forwards mail outside the company",
                           f"Inbox rule '{rname}' sends mail to {', '.join(ext)}. If nobody set this up on purpose, treat it as a "
                           "hacked mailbox: reset the password, sign the user out everywhere (Entra > user > Revoke sessions), "
                           "delete the rule and check the sign-in log."))
    # risky users (P2)
    try:
        risky = g.get("/identityProtection/riskyUsers", {"$filter": "riskState eq 'atRisk'"})
        info["risky"] = [r.get("userPrincipalName") for r in risky]
        for r in risky:
            findings.append(_f(f"risky:{r.get('userPrincipalName')}", "critical",
                               f"Microsoft flags {r.get('userPrincipalName')} as at risk ({r.get('riskLevel', '')})",
                               "Possible stolen password. Check Entra > Protection > Risky users, reset the password and revoke sessions."))
    except M365Error:
        info["risky"] = None   # needs Entra ID P2: skipped quietly
    # licences
    lic = []
    try:
        for s in g.get("/subscribedSkus"):
            if s.get("capabilityStatus") != "Enabled":
                continue
            total = (s.get("prepaidUnits") or {}).get("enabled", 0)
            used = s.get("consumedUnits", 0)
            if total >= 10000:     # free/viral SKUs
                continue
            lic.append({"sku": s.get("skuPartNumber"), "name": licence_name(s.get("skuPartNumber")), "total": total, "used": used, "free": max(total - used, 0)})
        unused = [l for l in lic if l["free"] > 0]
        disabled_lic = sorted(u["userPrincipalName"] for u in members if not u.get("accountEnabled") and u.get("assignedLicenses"))
        if unused:
            findings.append(_f("lic-unused:" + ",".join(f"{l['sku']}={l['free']}" for l in unused), "info",
                               "Unused licences: " + ", ".join(f"{l['free']} x {l['name']}" for l in unused),
                               "Paid for but not assigned. Reduce the count at the next renewal (admin.microsoft.com > Billing)."))
        if disabled_lic:
            findings.append(_f("lic-disabled:" + ",".join(disabled_lic), "info",
                               f"{len(disabled_lic)} disabled account(s) still have licences",
                               ", ".join(disabled_lic[:15]) + ". Remove the licence (keep the mailbox as shared if needed) to save money."))
    except M365Error as e:
        notes.append(f"Licences not checked ({e}).")
    info["licences"] = lic
    # app secret expiry
    exp = g.s.get("expiry")
    if exp:
        days = (datetime.fromisoformat(exp) - datetime.now()).days
        info["secret_days"] = days
        if days <= 30:
            findings.append(_f(f"secret:{exp}", "warning", f"The hub's Microsoft 365 app secret expires in {max(days, 0)} days",
                               "Entra > App registrations > the hub's app > Certificates & secrets > New client secret, then "
                               "paste it on Customer > Security > Microsoft 365."))
    return {"at": time.time(), "ok": True, "findings": findings, "info": info, "notes": notes}


def check(cust, notify=True):
    allr = CW.load(RESULTS)
    try:
        res = run_checks(cust)
    except (M365Error, requests.RequestException) as e:
        res = {"at": time.time(), "ok": False, "error": str(e)[:300], "findings": [], "info": {}, "notes": []}
    allr[cust] = res
    CW.save(RESULTS, allr)
    if notify and res["ok"]:
        CW.notify_new("Microsoft 365", cust, res["findings"], SEEN)
    return res


def results(cust):
    return CW.load(RESULTS).get(cust)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer")
    ap.add_argument("--print", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    for cust in ([a.customer] if a.customer else list(CW.load(SETTINGS))):
        r = check(cust, notify=not a.print)
        print(cust, "OK" if r["ok"] else r.get("error"))
        for f in r["findings"]:
            print(f"  [{f['severity']}] {f['title']}")
        for n in r["notes"]:
            print("  note:", n)


if __name__ == "__main__":
    main()
