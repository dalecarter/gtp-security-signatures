# GTP Security — malware detection signatures

Detection signatures for the GTP Security WordPress plugin, served from here
rather than shipped inside the plugin.

## Why this repo exists

The plugin scans client sites for webshells and suspicious code, so it has to
know what those look like. Keeping that list inside the plugin file meant the
plugin itself matched the patterns other scanners look for.

Shipping the strings in plain text got the plugin flagged by host-level
scanners (SiteGround, Imunify360). Base64-encoding them in v2.73.0 made it
worse, because a long array of base64 literals fed through `base64_decode()`
is the most recognisable webshell idiom there is — on 21 December 2026
Wordfence flagged `gtp-security-dashboard.php` as "File appears to be
malicious or unsafe" on a client site, and the client deleted the plugin.

Wordfence does not have this problem because Wordfence ships no signatures at
all; it fetches them at runtime. This repo is the same approach.

The plugin now contains no malware strings of any kind.

## Contract

`signatures.json`:

```json
{
  "schema": 1,
  "updated": "YYYY-MM-DD",
  "signatures": {
    "shell_names":         ["...webshell filenames..."],
    "php_suspicious":      ["...function names and tokens..."],
    "obfuscation_markers": ["...markers used in SEO-spam detection..."]
  }
}
```

**Plain strings only. Never regular expressions.** The plugin builds any
pattern it needs with `preg_quote()`, so a crafted entry here cannot cause
catastrophic backtracking on 175 client sites at once.

The plugin validates everything it reads: wrong shape, wrong types, an entry
that is too long, or too many entries, and the whole payload is rejected in
favour of the last good one. A group the plugin does not know about is
ignored, so a new group can be added here before the plugin understands it.

## How the plugin consumes this

Fetched from `raw.githubusercontent.com`, cached for 12 hours, with a jittered
refresh so a fleet-wide update does not arrive in the same minute. The last
good list is kept indefinitely and keeps being used if a fetch fails.

If no list has ever been fetched the scan reports **"not scanned — signatures
unavailable"**, never "clean". A security check that fails silently is worse
than one that is absent, because you would believe it.

## signatures.json.sig — signing the feed

From GTP Security 3.206.0 the plugin fetches `signatures.json.sig` alongside
the feed and **refuses the feed entirely** if it does not verify against a key
in `GTP_Security_Own_Plugins::KEYS`. Nothing authenticated this file before
that; it was trusted on the strength of HTTPS.

Refusing is safe because 3.205.0 gave the plugin the offline digest set to
fall back on, so a rejected feed costs sensitivity rather than all detection.

**That cuts both ways. Until the `.sig` is published, every site on 3.206.0 or
later runs on the offline set alone — sign and push before rolling the plugin
out.**

```sh
./sign.sh                       # uses ~/.ssh/id_ed25519
./sign.sh ~/.ssh/gtp_signing    # or name the key
```

The script regenerates `hashes.json` first so the digests match what is being
signed, then verifies its own output before telling you to push — a wrong key
or namespace is caught locally rather than by 175 client sites.

The namespace is `gtp-signatures`, not `manifest`. SSHSIG carries a namespace
so that a signature made for one purpose cannot be accepted for another, even
on the same key, and the plugin asks for each by name.

## hashes.json — the offline fallback

The plugin fetches `signatures.json` live on every scan and keeps no copy. A
GitHub outage, blocked egress or one timeout therefore left it with nothing
to match on, and several checks read that as a clean site — one of them
answered "appears safe" about a drop-in holding a packed shell. GTP Security
3.202.0 and 3.204.0 made them say so instead of lying; 3.205.0 uses this file
so they can keep working.

`hashes.json` holds one SHA-256 digest per signature and no signature. It is
generated from `signatures.json`:

```sh
python3 build-hashes.py            # write hashes.json
python3 build-hashes.py --check    # fail if it is out of date
```

The generator refuses to write a file in which any signature appears
verbatim.

**Why a hash and not a cipher.** A cipher has to be reversible, so it ships a
decoder, and an array of encoded literals fed through a decoder is the
webshell idiom itself — that is what v2.73.0 did and why Wordfence flagged the
plugin. A hash is one way: there is nothing to decode, and the plugin holds
hex strings and a comparison loop, which is what any integrity checker
contains.

**Why it still matches anything.** The plugin does not need the plaintext. It
takes candidate tokens out of the file it is scanning, hashes those, and tests
membership — the scanned file supplies the plaintext. Because the token came
from the file it can still be named in the finding, so an offline hit reads
the same as a feed hit.

**What it cannot cover.** Only exact tokens: 39 shell filenames, 19 function
names, 3 markers. The six substring entries (`$_POST[`, `$_GET[`,
`$_REQUEST[]`, `$_FILES[`, `\x` and one regex fragment) have no digest, and
they are strings that appear in every WordPress plugin ever written, so
leaving them in plain text costs nothing.

**Keeping it current.** The plugin ships its own copy at
`includes/gtp-sig-hashes.json`, so a signature change reaches the fleet
through `signatures.json` immediately and through the fallback at the next
plugin release. Being a release behind is expected: it is a fallback, not the
source of truth.

## Changing signatures

This file drives scanning on every site GTP manages. A bad edit means false
positives across the fleet, which is how this repo came to exist.

- Plain strings, one indicator each. No regex metacharacters.
- Prefer specific over broad. `wso112233.php` is useful; `admin.php` is not.
- `php_suspicious` is matched against files in `uploads/`, where no PHP
  belongs at all, so entries can be broader there than they could be against
  theme or plugin code.
- Keep it sorted and deduplicated.
- The plugin caches for 12 hours, so allow that long for a change to reach
  the fleet.

## Licence

Proprietary — GTP iCommerce Pty Ltd. The indicators themselves are public
knowledge; the list is published here only so client sites can read it
without credentials.
