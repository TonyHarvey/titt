# Using TITT: the simple user guide

Five minutes a day is enough. TITT watches every PC and server, fixes the small things by itself, and tells you about the rest. Every picture below is from the real hub, filled with made-up customers.

## The menu at the top

![The menu](img/nav.png)

| Page | Use it to |
|---|---|
| **Today** | See what needs you, first thing in the morning |
| **Overview** | Check every customer is healthy at a glance |
| **Machines** | Open one PC or server: its health, fixes and history |
| **Customer** | Things for a whole office: patch nights, security, agents, reports |
| **Ask** | Ask a question in plain English |
| **Settings** | Email, updates, customers and the hub itself |

**Colours:** green means fine, orange means it needs you, red means down or critical, and **Fixed by TITT** means it sorted itself out.

---

## 1. Every morning: open Today

**Today** shows everything since 6pm yesterday. The **Needs you** list (1) is your to-do list: each line has **Open** to look closer, a **Fix** button when TITT knows the fix, and **Ignore**. Below it you see what broke overnight and what TITT fixed by itself.

![The Today page](img/today.png)

When **Needs you** says 0, you're done for the day.

## 2. Is everyone OK? Overview

**Overview** gives the totals across all customers (machines online, alerts, updates waiting, restarts needed), then one card per customer. Click a customer's name at the top to see only theirs.

![The Overview page](img/overview.png)

## 3. Look at one machine

**Machines** lists every PC and server by customer. Each one says **healthy** or **alert**. Or type a name in **Find a machine** at the top right.

![The Machines list](img/machines.png)

A machine's page opens on **Health**: CPU, memory, the fullest disk, how long it's been on, updates waiting and temperature. Any alert sits at the top with its fix (1). **Live check** (2) looks at the machine right now and says what's wrong in plain English.

![A machine's Health tab](img/machine.png)

## 4. Fix something

Open the machine's **Fix it** tab (1) and press the button for the job, such as **Clean up** to free disk space (2). Every fix runs once, straight away, and is logged and emailed to you. Anything that could disturb someone (like a restart) asks you to type the machine's name first.

![The Fix it tab](img/fixit.png)

Progress and results show on the **Activity** tab.

## 5. Not a real problem? Ignore it

Press **Ignore** next to an alert. Pick how long (a day, a week and so on) and add a reason if you like. The alert stops emailing you and leaves the Overview. Undo it any time in **Settings > Ignored alerts**.

![Ignore an alert](img/ignore.png)

> **A machine that's off on purpose** (a spare PC, a weekday-only server): on its **Fix it** tab use **Mark as switched off on purpose**, so it doesn't alert while it's off.

## 6. Alert emails

When something goes wrong, you get an email that says what happened, the likely causes, how to fix it now and how to stop it happening again. Most have **Fix it**, **Investigate** and **Ignore** buttons; each opens the hub, which asks you to approve before anything runs.

![An alert email](img/alert-email.png)

## 7. Ask the hub

**Ask** answers questions about your customers in plain English, such as *"Which machines need a restart?"* or *"Why did ACME-DC01 restart?"*. Type your question and press **Ask**, or tap one of the examples. It can suggest a fix, but it never runs one without you pressing the button.

![Ask the hub](img/ask.png)

## 8. Keep the hub up to date

When a new version is out, an **update available** label appears at the top of every page. Go to **Settings > Hub upkeep** and press **Update now**. The hub backs itself up, updates and restarts in about 20 seconds.

![Update now](img/update-now.png)

Agents on the PCs update themselves from **Customer > Agents**.

## 9. On your phone

The **TITT** app shows the same Today, Overview and machine pages, and buzzes you for critical alerts. See Step 9 of the [install guide](INSTALL.md).

---

## Quick answers

| If you want to... | Go to |
|---|---|
| Add a new customer | Settings > Customers > Add a customer |
| Install Windows updates on a PC now | The machine > Fix it > Windows Update > **Start** |
| Install updates overnight, every month | Customer > Patch nights |
| Remote control a PC | The machine > **Remote control** (top right) |
| See a customer's security score | Customer > Security |
| Monthly report for a customer | Customer > Reports |
| Turn automatic fixes on or off | Settings > Auto-heal |
| Check the hub itself is healthy | Settings > Hub health > **Run health test** |
| Locked out after wrong passwords | Wait 15 minutes, or use another device |
