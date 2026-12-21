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
