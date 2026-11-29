# Licensing

Copyright (C) 2026 Arik W. (https://wzmn.net)

NetVeto is offered under two licenses. Pick the one that fits.

## 1. GNU GPL v3.0 or later — free

The default, in [`LICENSE`](LICENSE). Anyone may use, change and redistribute NetVeto, for any purpose, commercial included, on the GPL's conditions: what you distribute that
is based on NetVeto must be released under the GPL too, with its complete source code.

## 2. Commercial license — on request

For using NetVeto, or code from it, in a product whose source you do not want to
release under the GPL (a closed-source product, a bundled product, a customised build for a
customer).

To ask for one, [open an issue](https://github.com/arikw/netveto/issues) on GitHub.

## No warranty

Under the GPL, NetVeto comes with no warranty and no liability for damage (sections 15–16 of
[`LICENSE`](LICENSE)); see also the "No warranty" section of the [`README`](README.md). A
commercial license sets its own terms of warranty and liability in the agreement itself.

## Why both

The GPL keeps NetVeto and everything built on it open. Companies that need to keep
their code closed can still use it, by agreement. This only works because the copyright of all of
NetVeto's code is held by one owner; see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Third-party code

NetVeto uses libraries and data under licenses compatible with GPL-3.0:

| Library or data | License |
|---|---|
| WebView2Loader.dll (Microsoft WebView2 SDK, shipped with the programs) | BSD-3-Clause |
| Preact (`ui/vendor`) | MIT |
| windows, windows-core (Microsoft's Rust bindings for Windows) | MIT or Apache-2.0 |
| webview2-com | MIT |
| serde, serde_json | MIT or Apache-2.0 |
| VirusTotal mark (Simple Icons) | CC0-1.0 |
| Port names (IANA Service Name and Port Number Registry, `ui/ports.js`) | public registry data |

These keep their own licenses; dual licensing covers only NetVeto's own code. Their full notices
are in [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
