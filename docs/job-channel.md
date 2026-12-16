# Job channel: PCs fetch signed jobs from the hub (hub 2.58.0, agent 1.7.0)

## Why

Up to hub 2.57 the hub ran every fix, update, restart and check on a Windows machine by reaching in over **WinRM**:

* the hub had to be able to reach port 5985 on every PC (through the site's VPN box),
* it kept an **admin password** for every customer (or every PC at a workgroup site like home),
* it signed in with **NTLM**, which Microsoft has deprecated in favour of Kerberos and is removing step by step from
  new Windows versions,
* workgroup PCs needed a local admin account each, and laptops were only reachable while on the office network.

Commercial RMM tools (NinjaOne, Datto, Tactical RMM...) work the other way round: a small agent on each PC calls out to
the server and asks for work. That is what the job channel does.

## How it works

```
PC (TITT job agent, SYSTEM)                      site box (optional)                 hub
  every ~25 s: GET /agent/v1/next  ── HTTPS ──►  :8444 relay (passes bytes on) ──►  :8443  holds the question open
                                                                                          until a job comes (long poll)
  ◄── {payload, sig} ───────────────────────────────────────────────────────────────  job signed with the hub's key
  checks pin + signature + machine + expiry + not seen before
  runs it in a new PowerShell (time limit)
  POST /agent/v1/result {exit, stdout, stderr} ───────────────────────────────────►  the waiting fix gets its answer
```

* **Same jobs as before.** `actions._ps()` (used by every fix) tries the job channel first. The PowerShell it sends
  is exactly what WinRM ran, so nothing else in the hub changed.
* **Fast.** The agent's question stays open for up to 25 seconds, so a job starts within about a second.
* **Per customer, three ways** (Customer > Agents > Job channel):
  * *auto* (default): the job channel when the machine's agent is online, otherwise WinRM.
  * *job channel only*: the hub never uses WinRM there, so the admin accounts can be removed and the hub's WinRM
    firewall rule closed on every PC (a button does it, and the start-up policy won't open it again).
  * *WinRM only*: as before.

## Security (the best practices it follows)

| Threat | Protection |
|---|---|
| Someone pretends to be the hub | The agent pins the hub's certificate (SHA-256 fingerprint). No CA, no name checks to get wrong. |
| Someone in between changes a job | Every job is signed with the hub's own RSA-3072 key (`STATE_DIR/agent-signing.pem`, 600, never leaves the hub). The agent got the public key at enrolment, over the pinned connection. |
| A stolen agent secret | The secret only lets that agent ask for *its own* jobs and post results. It can't make anything run anywhere. The hub stores only its SHA-256. Revoke it on Customer > Agents. |
| A job replayed or sent to the wrong PC | The signed job names the agent and the computer and expires after 2 minutes. The agent keeps the last 500 job ids and never runs one twice. |
| A leaked enrolment token | It only lets a PC *ask* to join. New agents wait for approval, and so does a reinstall for a machine that already has an agent. Make a new token at any time. |
| The site box | It only passes encrypted bytes on (`systemd-socket-proxyd`, sandboxed). It can't read or alter anything. |
| Brute force | 10 wrong tokens or secrets from one address in 15 minutes locks that address out for 15 minutes. |
| The agent's own files | `C:\ProgramData\monitoring\agent` is SYSTEM and Administrators only. |

What it doesn't change: the hub can still run anything on a PC, just as it could with a domain admin password. Guard
the hub itself (it stays off the internet, behind WireGuard).

## Setting it up

1. **Hub:** update to 2.58.0. HTTPS must be on (it is on every hub since 2.14).
2. **Each site behind a VPN:** on the site's monitoring box run `sh site/agent-relay.sh` once (from the site kit in
   the release). New sites made with Add a customer get the relay by themselves.
3. **Customer > Agents > Job channel:** check the address the PCs use (the site box, `https://<box>:8444`; a site on
   the hub's own network uses the hub's address and port 8443). Then either:
   * press **Set it up on the online ones now** (uses WinRM one last time), or
   * on a PC, as an administrator, run the line the card shows, or
   * run `Install-Monitoring.ps1` with `-HubUrl -HubPin -Customer -EnrollToken` (once is enough; later runs and the
     start-up policy keep the agent up to date).
4. **Approve** the agents on the card (or tick *Approve new agents automatically*).
5. When every machine shows *online*, switch the customer to **Job channel only**, press **Close the hub's WinRM way
   in on every PC**, and remove the admin accounts on Settings > Customers.

## Limits (honest list)

* **Laptops away from the office** fetch jobs only when they can reach the site box or the hub (on site, or over a
  VPN). The hub stays private on purpose, so there is no public address for them.
* **Deploying the agent to a brand-new PC** (Customer > Agents > discovery's *Deploy*) still uses WinRM, or the start-up
  policy, or the line on the card. After that, the job channel takes over.
* Jobs run as **SYSTEM** (WinRM ran them as the admin account). For local work this is the same or more. A job that
  needs another server's file share uses the PC's computer account on the network. The agent-share steps run on the
  file server itself, so they are not affected.
* PowerShell 5.1 (every supported Windows) is the target. The agent was tested end to end with PowerShell 7 on Linux
  against the real hub (`step3/tests/test_agent_channel.py`, in CI). **It has not yet run on a real Windows PC.**
