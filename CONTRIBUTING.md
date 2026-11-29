# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Before your first pull request: the contributor agreement

NetVeto is dual-licensed (GPL-3.0-or-later for everyone, and a commercial license on
request; see [`LICENSING.md`](LICENSING.md)). Dual licensing is only possible when one owner holds
the copyright to all of the code. So contributions are accepted on this condition, which you
confirm by adding the line below to your pull request description:

> I have the right to submit this contribution, and I assign its copyright to the Interactive
> Firewall copyright holder (Arik W., https://wzmn.net), who may license it under the
> GPL-3.0-or-later and under other licenses, including commercial ones. The contribution will
> always remain available under the GPL-3.0-or-later.

*This is a plain-language agreement, not legal advice.* If your employer may own code you write,
ask them first, and open an issue before sending code: we will sort out a formal agreement with
them.

## Practical notes

- Build inside the container (see [`README.md`](README.md)); the program targets Windows and is
  cross-compiled on Linux.
- Every text on screen goes through `tx()` in `ui/app.js`, with its English in `ui/i18n-en.js`;
  `python3 scripts/i18n-check.py` must report no missing texts.
- No telemetry, and no network requests the user did not ask for.
