# Set up TITT: the simple install guide

About an hour from nothing to your first customer's PCs showing up. Every picture below is from the real hub, filled with made-up customers (Acme Dental and Northfield Accountants).

![How TITT fits together](img/how-it-fits.svg)

**How it fits together.** The **hub** runs on your own network and is where you look at everything. At each customer a small **site box** collects the readings from their PCs and servers and sends them to the hub through a private **WireGuard VPN**. Each Windows machine runs a small **agent** that reports its health.

> **You will need**
> * A Proxmox host (best), or any Debian/Ubuntu machine or VM, with 2 cores, 2 GB of memory and 32 GB of disk free.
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

## Step 6. Add a customer

1. **Once only:** on your router, forward **UDP port 51820** to the hub.
2. **Settings > Customers > Add a customer.** Fill in a short name, the customer's network (e.g. `192.168.50.0/24`), your public address, and the customer's admin account. Press **Add customer**.

![Add a customer](img/add-customer.png)

3. About 20 seconds later, reload the page and press **Download site installer**.
4. At the customer, copy the file to their Proxmox host (or a small Debian VM) and run:

```bash
bash site-install-NAME.sh
```

It builds the site box, connects it to your hub and checks the hub answers. Delete the file afterwards.

## Step 7. Give the hub an admin account for fixes

So the **Fix it** buttons and updates can run, the hub needs an admin account at each customer. If you didn't give one in Step 6, add it in **Settings > Customers > Admin account for fixes** and press **Save**.

![Admin account for fixes](img/admin-account.png)

> **PCs not on a domain** (like a home network): give each PC its own local admin account by typing the PC's name in **Machine**.

## Step 8. Put the agent on the PCs

Open **Customer > Agents**.

* **On a domain:** fill in **Agent share and Group Policy** once. Every PC installs the agent by itself at its next restart.
* **PCs that are on now:** press **Scan now** (1), then **Deploy agent** next to each one it finds.
* **A PC it can't see:** type its name or IP in **Add a machine** (2).

![Machines not monitored yet](img/agents.png)

PCs appear on the hub within about 5 minutes.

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
