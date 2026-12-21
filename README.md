# forgepath-nemesiis-check

A safe, remote checker for **CVE-2026-142748** ("NemesIIS"): an unauthenticated
code-injection RCE in the ASP.NET runtime compilation pipeline of .NET
Framework 3.5 and 4.6.2 through 4.8.1, fixed by Microsoft on December 8, 2026.
A related IIS flaw, CVE-2026-105519, was fixed in an out-of-band update on
December 10, 2026 — see [Remediation](#remediation).

Written by [ForgePath Security](https://forgepath.com) from our own root-cause
analysis and lab reproduction. Read the full write-up:
**https://forgepath.com/resources/nemesiis-cve-2026-142748**

> **Authorized use only.** Run this only against systems you own or are
> contracted to test. Unauthorized use against systems you do not control may
> be illegal in your jurisdiction.

## What it does, and does not, do

This tool sends a small number of HTTP requests to a target and checks for a
response header the tool itself asked the target to set. That is the only
reliable remote signal for this bug — there is no version banner to read
instead, so confirming it means exercising it once, minimally.

- It **does** cause the target to compile and run a tiny piece of injected
  code, once per request, whose entire effect is setting one response header,
  then ending the response.
- It does **not** execute attacker-supplied commands, does not open a shell,
  does not write files, does not read or exfiltrate data, and does not persist
  anything on the target. There is no command-execution mode in this tool at
  all — compare that to ForgePath's internal proof-of-concept, built for the
  same research and never published, which does demonstrate full command
  execution in our own isolated lab.
- Each run tries a short, fixed list of in-box Windows file paths (see
  `WINSXS_DIRS` in the script) that are present on affected IIS/ASP.NET hosts
  regardless of the application installed. It does not touch application
  code or data.

If you want zero interaction with the vulnerable code path, don't run this —
instead check your installed updates directly (see
[Remediation](#remediation)) or use a credentialed/file-based scanner that
reads `System.Web.dll`'s file version.

## Requirements

Python 3.7+, standard library only. No install step, no dependencies.

## Usage

```
python3 forgepath_nemesiis_check.py example.com
python3 forgepath_nemesiis_check.py example.com:8080 --timeout 15
python3 forgepath_nemesiis_check.py https://example.com -v
python3 forgepath_nemesiis_check.py --targets-file hosts.txt --json > results.jsonl
```

`--targets-file` takes one host per line (`#` comments allowed) — handy for
checking a list of your own assets in one run.

### Exit codes (for scripts and CI)

| Code | Meaning |
|---|---|
| 0 | Not confirmed vulnerable (patched, filtered, or app targets .NET 4.6.2+) |
| 2 | Vulnerable |
| 1 | Usage error or the target could not be reached at all |

### Sample output

```
$ python3 forgepath_nemesiis_check.py 10.0.0.5 -v
  [*] Windows Server 2022 (amd64)  -> HTTP/1.1 200 OK
[+] VULNERABLE  10.0.0.5
    matched build: Windows Server 2022 (amd64)
    This server will compile and execute attacker-supplied code from an
    unauthenticated request. Install the December 2026 .NET Framework
    update (KB5137287 or your OS's equivalent) and the out-of-band IIS
    update for CVE-2026-105519, then restart. See the ForgePath write-up:
    https://forgepath.com/resources/nemesiis-cve-2026-142748
```

## Why some hosts won't be confirmed

A "not confirmed" result does not guarantee a host is patched. Reasons a
genuinely vulnerable host might not respond to this tool:

- Any application on the site declares `<httpRuntime targetFramework="4.6.2"` or
  later — this disables the legacy path handling the exploit chain relies on.
- A WAF, reverse proxy, or load balancer normalizes or rejects the unusual
  characters the request needs.
- The six in-box file paths this tool tries don't match the target's exact
  Windows/.NET build. Microsoft's advisory lists the complete affected matrix;
  this tool covers the common server builds, not every one.

For a definitive answer, check the installed update directly on the host (see
below), or use a credentialed scanner that reads the `System.Web.dll` file
version.

## Remediation

1. Install the applicable **December 8, 2026 cumulative update for .NET
   Framework** (`KB5137287` for Windows Server 2022/.NET 4.8 and 3.5; your OS's
   equivalent otherwise — check the Microsoft Security Update Guide for
   CVE-2026-142748).
2. Install the **out-of-band IIS update** for **CVE-2026-105519**
   (`KB5143584` for Windows Server 2022; check the Update Guide for your OS).
3. **Restart the server.** Recycling the IIS app pool is not enough; the fix
   is in a .NET Framework assembly that is only reloaded on a full restart.
4. Confirm the fix: `System.Web.dll`'s file version should read `4.8.4813.0`
   (.NET 4.8) or `4.8.9366.0` (.NET 4.8.1) or later, and re-running this tool
   should report "not confirmed."

If you cannot patch immediately, Microsoft's advisory lists temporary
mitigations (restricting access, a WAF rule, and forcing a modern
`targetFramework`) — these reduce risk but are not a substitute for patching.

## How the detection works, briefly

The vulnerable code path writes part of the request path into a compiler
directive (a VB `#ExternalSource(...)` line) without escaping it. A right
double quotation mark (`”`, U+201D) closes that directive early, a line
separator (U+2028) ends the generated line, and the rest of our request
becomes code that runs once the type is loaded. The full root-cause
write-up, with our own before/after patch diff, is on the ForgePath blog
(linked above).

## Credits

Built by ForgePath Security from our own lab reproduction and patch diff.
The general technique — a marker response header as remote proof for this
specific CVE — is the same approach used in public write-ups on this bug,
including Ahmed Memon's analysis and the `mainaamos/cve-2026-142748` and
`quantum-hacker0/blog-labs` repositories. We read those as reference; this
tool's code is our own.

## License

MIT - see [LICENSE](LICENSE).
