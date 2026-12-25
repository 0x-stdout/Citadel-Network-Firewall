# Third-party notices

Citadel itself is Copyright © 2026 Mukhtar and licensed under the GPL-3.0 (see `LICENSE`). The Rust libraries it is built
with are under permissive licences (mostly MIT and/or Apache-2.0, listed below), which can be used in a GPL-3.0 program.

## Data

**WindowsSpyBlocker** — <https://github.com/crazy-max/WindowsSpyBlocker> — © 2016-2022 CrazyMax — MIT licence.
The built-in blocklist addresses (`assets/blocklist.txt`: telemetry, update and applications groups) are copied
from the firewall lists of this project (dated 2022-05-16). Licence text:

    MIT License

    Copyright (c) 2016-2022 CrazyMax

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

**System rules and ready-made rules** (`assets/rules.txt`) were written for Citadel from public specifications:
ports, protocols and multicast addresses from the IETF RFCs (DNS RFC 1035, DHCP RFC 2131 and DHCPv6 RFC 8415,
NTP RFC 5905, mDNS RFC 6762, LLMNR RFC 4795, IGMP RFC 3376, SNMP RFC 3411, IKE RFC 7296 and L2TP RFC 2661)
and from Microsoft's "Service overview and network port requirements for Windows"
(<https://learn.microsoft.com/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements>).
Which rules exist and which start enabled is Citadel's own choice.

## Online threat lists

Citadel ships only the web addresses of these lists; their contents are downloaded on your PC
when you add them, under each provider's own terms: Spamhaus DROP (spamhaus.org), abuse.ch
Feodo Tracker, Proofpoint Emerging Threats, FireHOL blocklist-ipsets, CINS Army (cinsscore.com),
IPsum (stamparm), malware-filter (curbengh, gitlab.io), Phishing Army (phishing.army).

## Icons

The Citadel icon set (`assets/citadel-*.png`, `assets/citadel.ico`) is an original shield-and-padlock
design made for this project, the same shape as the shield in the program's header.

## Rust libraries

Citadel is built with these open-source crates (and their dependencies), each under its own
license, mostly MIT and/or Apache-2.0:

| Crate | Use |
|---|---|
| eframe / egui / egui_extras | Window and user interface |
| windows-sys | Windows API bindings (WFP, IP Helper, DPAPI, CNG, …) |
| tray-icon | Notification-area icon and menu |
| image | PNG decoding and screenshots |
| serde, serde_json | Saving the profile |
| chrono | Dates and times |
| dirs | Finding the AppData folder |
| embed-resource | Program icon resource |

Run `cargo tree` for the full list and `cargo about` (or similar) to collect license texts if
you redistribute Citadel.

## Fonts

Citadel's text is set in **Inter** (Regular and SemiBold), built into the program. Inter is
Copyright The Inter Project Authors, licensed under the SIL Open Font License 1.1
(https://github.com/rsms/inter); the licence text is in `assets/fonts/Inter-LICENSE.txt`.

The Segoe UI fonts installed with Windows are read at run time as a fallback for any characters
Inter doesn't have; they are not redistributed.
