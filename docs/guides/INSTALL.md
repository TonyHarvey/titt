# Set up TITT: the simple install guide

About 30 minutes for the hub, once. Then about 10 minutes per customer: type a name, paste one line at the site, press one button. Every picture below is from the real hub, filled with made-up customers (Acme Dental and Northfield Accountants).

![How TITT fits together](img/how-it-fits.svg)

**How it fits together.** The **hub** runs on your own network and is where you look at everything. At each customer a small **site box** (a container, a VM, a few Windows services or Docker containers on a NAS) collects the readings from their PCs and servers and sends them to the hub through a private **WireGuard VPN**. Each Windows machine runs a small **agent** that reports its health.

> **You will need**
> * For the hub: a Proxmox host (best), or any Debian/Ubuntu machine or VM, with 2 cores, 2 GB of memory and 32 GB of disk free.
> * At each customer: their Proxmox host, a Windows server, or (for a small office) nothing at all.
> * A Gmail address to send alerts from, and a Gmail **app password** for it (myaccount.google.com/apppasswords).
> * Optional: an AI key (Gemini or Claude) for the plain-English advice, and a GitHub token for one-click updates.

---

## Step 1. Install the hub

1. On GitHub, open **TonyHarvey/titt > Releases** and download the newest `hub-X.Y.Z.tar.gz`.
2. Copy it to your Proxmox host (for example with WinSCP, or `scp hub-*.tar.gz root@PROXMOX-IP:/root/`).
3. On the Proxmox host, as root, run:

```bash
cd /root && tar xzf hub-*.tar.gz && bash step3/hub-install.sh
```

4. Pick **1** (a new container on this Proxmox host) and answer the questions:

| It asks | What to type |
|---|---|
| Restore from a backup? | Press **Enter** (new hub) |
| Your business name | Shown on reports |
| Hub admin password | 10 characters or more. Write it down |
| Email for alerts | Where alerts go |
| Gmail address and app password | The account that sends them |
| AI key | Optional. Press **Enter** to skip |
| GitHub token | Optional. Press **Enter** to add it later |
| IP address | A **fixed** one, e.g. `192.168.70.50/24` |

It finishes with the hub's web address, for example `http://192.168.70.50:8080`.

> **No Proxmox?** Pick **2** inside a Debian VM (Hyper-V: Generation 2, 4 GB, 40 GB disk), or **3** for Docker.

## Step 2. Sign in

Open the address from Step 1 in your browser. User name **admin**, password from Step 1. Tick **Keep me signed in** on your own computer.

![The sign-in page](img/signin.png)

## Step 3. Follow the set-up checklist

Go to **Settings > Hub health**. The checklist shows what is done and what is left, worked out from what the hub can really see. Click any orange **to do** to go straight to it. The steps below are the ones that matter most.

![The set-up checklist](img/checklist.png)

## Step 4. Turn on alert emails

**Settings > Hub upkeep > Email and phone alerts.** Type where alerts go, the Gmail address that sends them and its app password, then **Save**. The hub signs in once to check it works.

![Email settings](img/email.png)

## Step 5. Turn on one-click updates

**Settings > Hub upkeep > Updates from GitHub.** Make a read-only token on GitHub (your picture > Settings > Developer settings > Fine-grained tokens, only this repository, **Contents: Read-only**), paste it in and **Save**.

![GitHub token](img/github.png)

## Step 6. Add a customer (about 10 minutes each)

1. **Once only:** on your router, forward **UDP port 51820** to the hub.
2. **Settings > Customers > Add a customer.** Type the customer's name (for example *Acme Dental*) and choose where their small monitoring box (the **site box**) runs:

| They have | Choose | What you paste, and where |
|---|---|---|
| A Proxmox host | **Proxmox host** (most complete) | One line in the host's **Shell**. It makes a small container and looks after the host too. |
| A Windows server with Hyper-V | **Windows server, as a Hyper-V VM** | One line in an **admin PowerShell** on that server. It makes a small VM. |
| A Windows server, no Hyper-V | **Windows server, as Windows services** | One line in an **admin PowerShell**. It installs "TITT Site" services. |
| Up to about 10 PCs, no server | **No site box: just the PCs** | Nothing. You run one file on each PC instead (Step 7). |
| A NAS or Linux server with Docker | **NAS or Linux server, with Docker** | One line as **root** (Synology/UGREEN: SSH in, then `sudo -i`). It starts the site box as containers. Synology needs Container Manager. |
| A Debian or Ubuntu machine or VM, no Docker | **Proxmox host**, and paste the line as root on that machine | Same line as Proxmox. |

The first time, open **More options** and type your hub's public address (like `vpn.example.co.uk:51820`). The hub remembers it.

3. Press **Add customer**. A few seconds later a **Copy** button appears with the line to paste.
4. At the customer, paste it where the table says and press Enter. It ticks off each part as it goes (VPN, Prometheus, Proxmox, internet checks, site helper) and ends with **All done**. The hub's page ticks along with it. Nothing is left behind to delete.

> **It says the hub doesn't answer?** Check UDP 51820 is forwarded to the hub, then paste the same line again: it carries on from where it stopped. A line works for 24 hours; **Make a new line** gives a fresh one.

## Step 7. Put the agent on the PCs

Open **Customer > Agents**. The **Getting this site ready** card at the top shows what is done and has one button on each line that isn't. Press **Put the agent on every PC**:

* **On a domain:** the hub uses the domain controller it found on the network. Add the domain's admin account first (**Settings > Customers > Admin account for fixes**). PCs that are on get the agent now; the rest at their next restart.
* **No domain** (a workgroup): download **TITT-Setup-NAME.cmd**, put it on a USB stick or a shared folder, double-click it on each PC and click **Yes**. It works for 7 days.
* **No site box:** press **Download a set-up file for a PC** once per PC and run each file on its PC. Each file is for one PC only (it holds that PC's VPN key): delete it afterwards.

New agents are approved by themselves. PCs appear on the hub within a few minutes.

## Step 8 (optional). Extras

**Customer > Agents > Extras** adds server hardware cards (Dell iDRAC, HPE iLO), managed switches and the phone system from short forms. Turn SNMP on on the device first. Devices the hub found on the network are suggested. You're done when every line on **Getting this site ready** is ticked: the card folds away, and comes back by itself if something at the site stops working.

## Step 9 (optional). The phone app

1. In the newest **TITT for Android** release on GitHub, download the `.apk` and open it on your phone.
2. Type the hub's address, check the certificate matches **Settings > Hub upkeep > Secure connection**, and sign in.
3. Allow notifications. Critical alerts now reach your phone.

Away from home? **Settings > Hub upkeep > Phones and tablets (WireGuard)** gives your phone its own VPN to the hub.

<img src="img/phone.png" width="260" alt="The TITT phone app">

---

## You're done

When the set-up checklist is all green, the hub is looking after everything. Now read the **[user guide](USER-GUIDE.md)**.

**Something not right?** Settings > Hub health > **Run health test** tries every part of the hub and tells you in plain English what doesn't work. The full technical guide is [INSTALL-GUIDE.md](../../INSTALL-GUIDE.md).
