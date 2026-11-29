# Security

NetVeto runs as a Windows service with full system rights and decides what may reach the network,
so a weakness in it can matter. Thank you for reporting one privately.

## Reporting a vulnerability

Use GitHub's private reporting: the repository's **Security** tab → **Report a vulnerability**.
Please do not open a public issue for it.

Include what is needed to reproduce it: the NetVeto version, the Windows version, the steps, and
what an attacker needs (any local user, an administrator, a malicious network name or server).
You will get an answer within a week. A fix is released before the details are published, and you
are credited unless you prefer otherwise.

## What counts

- A local program, without administrator rights, that can change NetVeto's decisions, turn it
  off, read the stored API keys, or run code with NetVeto's rights.
- Network data (host names, DNS answers, server responses) that can run script in NetVeto's
  windows, crash the service, or make it allow what it should block.
- Anything that makes protection fail open without the user knowing.

Out of scope: an attacker who already has administrator rights on the computer (they can change
Windows Firewall directly), and programs that bypass name-based rules by resolving names
themselves (a documented limitation, see the README).
