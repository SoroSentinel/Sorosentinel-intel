---
title: Check in SoroSentinel links
---

# Check in SoroSentinel links

A wallet, dApp, explorer or forum post can link someone straight to a check of
one transaction. The link opens Guard's web playground, which decodes the
transaction in the browser and shows what each operation does to each account,
the findings, and what was not checked.

## The URL format

```
https://sorosentinel.github.io/Sorosentinel-guard/#tx=<URL-encoded envelope or web+stellar:tx link>&network=<public|testnet|futurenet|standalone>
```

- `tx` is a base64 transaction envelope, or a whole SEP-7 `web+stellar:tx?...`
  link, URL-encoded.
- `network` is optional. Without it, the page uses the passphrase inside a SEP-7
  link, or its own network setting. An unknown value is ignored rather than
  guessed.
- Everything after `#` is the URL fragment. Browsers never send the fragment to
  a server, so the transaction stays on the reader's machine. The playground
  page itself is not allowed to make network connections (its CSP sets
  `connect-src 'none'`).
- The page accepts only envelopes and SEP-7 links. A secret key, an address, a
  hash or anything else is refused, and the page never echoes it back.
- The page refuses fragments longer than 400,000 characters.

## Building a link

From a terminal, after installing the CLI from its GitHub release:

```bash
npm install -g https://github.com/SoroSentinel/Sorosentinel-guard/releases/latest/download/sorosentinel.tgz
sorosentinel link -f tx.txt --network public
```

From JavaScript, without any library:

```js
const params = new URLSearchParams({ tx: envelopeBase64, network: "testnet" });
const url = `https://sorosentinel.github.io/Sorosentinel-guard/#${params}`;
```

Only put an envelope or a SEP-7 link in `tx`, never a whole JSON object or
anything else from the user's session.

Guard's source also has `checkUrl()` (`packages/cli/src/link.ts`). It reduces
JSON input to its envelope, refuses a custom network passphrase (a link can't
express one), and throws on anything `check` would refuse. The released
package ships only the command-line tools, so `checkUrl()` is not importable
from it yet. The
[playground README](https://github.com/SoroSentinel/Sorosentinel-guard/tree/main/packages/playground#check-in-sorosentinel-links)
has a badge plus copy-paste Markdown and HTML.

## What a link does not do

- It does not sign or submit anything, and it never asks for a key.
- It checks the transaction offline. Until a signed snapshot is published,
  counterparty checks do not run, so every result is `partial` and lists
  `NC-COUNTERPARTY-SIGNALS` under what was not checked.
- A result describes the transaction's effects. It is an indicator, not a
  determination of intent or wrongdoing.
