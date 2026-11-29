NetVeto - an interactive firewall for Windows

NetVeto asks you each time a program tries to reach the network, and remembers your answers.

Installed in:   C:\Program Files\NetVeto\
Rules, settings, log:  C:\ProgramData\NetVeto\   (administrators only)

Icon by the clock: left click opens NetVeto; right click: pause protection, mute questions.
Protection starts OFF until you turn it on. The first time, it turns itself off again after
5 minutes unless you keep it on, in case something important stops working.

Update: run the new NetVeto-setup.exe and answer "yes". Rules and settings stay.
Remove: Settings -> Remove NetVeto. Windows Firewall goes back to how it was before.

If the internet stays blocked, run as administrator:
  "C:\Program Files\NetVeto\netveto-engine.exe" --restore

NetVeto is provided as is, without warranty. See LICENSE.txt (GPL-3.0-or-later) and
THIRD-PARTY-NOTICES.txt. Source and help: https://github.com/arikw/netveto
