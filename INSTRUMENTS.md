# Instruments

Medjed runs commodity security tools through typed manifests. A manifest is an
invocation descriptor: it names the binary, the technique kinds it may serve,
its reversibility, whether it prefers the egress lane, and the closed set of
parameters the kernel may render into argv. The manifest is not a copy of the
tool, a wrapper library, or a license grant.

The shipped set is **63 JSON manifests** under `instruments/` plus **four
compiled-in entries** (`nmap`, `httpx`, `nuclei`, `hydra`), for 67 instrument
names. The four built-ins remain available under their own names; the manifests
add tuned variants under distinct names such as `recon-nmap` and `spend-hydra`.
A manifest may not redefine a built-in, and a manifest that references an
undeclared parameter, an unknown kind, or a duplicate name refuses the whole
load.

## How to read the table

- **Name** is the instrument name used in an action's `instrument` field.
- **Binary** is the executable the manifest renders. Medjed does not ship these
  binaries; install them from their upstream projects.
- **Kinds** are the action kinds the instrument may serve. A missing kind is a
  refusal, not a fallback.
- **Reversibility** is the worst effect an invocation can have: `read` leaves
  the target unchanged, `write` changes recoverable state, `destructive` can
  remove or break state and always requires a destructive class.
- **Prefers lane** means the instrument is most useful through the egress
  plane. It is advice recorded in the decision, not a gate; only the RoE can
  require the lane.

The table is a capability map, not a license grant. Each instrument keeps its
own upstream license and repository. Medjed does not vendor, relicense, or
warrant these programs. Check the upstream project for the license, the exact
version, and the flags the manifest renders; the manifests are the
authoritative invocation definitions. Where a project's licensing is unclear,
the answer is "see upstream", not an assumption.

## Built-in instruments

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `nmap` | nmap | probe, scan | read | no |
| `httpx` | httpx | probe | read | yes |
| `nuclei` | nuclei | scan, verify | write | yes |
| `hydra` | hydra | credential | write | yes |

## Network discovery and mapping

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `recon-nmap` | nmap | scan | read | no |
| `masscan` | masscan | scan | read | no |
| `naabu` | naabu | scan | read | no |
| `rustscan` | rustscan | scan | read | no |
| `nc` | nc | probe, lateral | read | no |

## DNS, OSINT, and URL discovery

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `recon-amass` | amass | probe | read | no |
| `recon-subfinder` | subfinder | probe | read | no |
| `subfinder` | subfinder | probe | read | no |
| `recon-dnsx` | dnsx | probe | read | no |
| `recon-dnsrecon` | dnsrecon | probe | read | no |
| `recon-whois` | whois | probe | read | no |
| `recon-uncover` | uncover | probe | read | no |
| `recon-gau` | gau | probe | read | no |

## Web content discovery and inspection

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `recon-httpx` | httpx | probe | read | yes |
| `whatweb` | whatweb | probe | read | no |
| `nikto` | nikto | scan, verify | read | no |
| `wpscan` | wpscan | scan, verify | read | no |
| `recon-wpscan` | wpscan | scan, verify | read | yes |
| `ffuf` | ffuf | scan | read | no |
| `recon-ffuf` | ffuf | scan | read | yes |
| `feroxbuster` | feroxbuster | scan | read | no |
| `gobuster` | gobuster | scan | read | no |
| `recon-katana` | katana | scan | read | yes |
| `recon-arjun` | arjun | scan | read | yes |
| `recon-jsluice` | jsluice | probe | read | no |
| `recon-graphw00f` | graphw00f | probe | read | yes |
| `recon-git-dumper` | git-dumper | scan | read | yes |
| `recon-trufflehog` | trufflehog | scan | read | no |
| `recon-kr` | kr | scan | read | yes |

## Web verification and exploitation

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `recon-nuclei` | nuclei | scan, verify | write | yes |
| `recon-sqlmap` | sqlmap | verify, exploit | write | yes |
| `sqlmap` | sqlmap | verify, exploit | write | no |
| `recon-dalfox` | dalfox | verify | write | yes |
| `recon-jwt_tool` | jwt_tool | verify | read | no |
| `recon-h2csmuggler` | h2csmuggler | verify | write | yes |
| `recon-curl` | curl | probe, verify | read | yes |
| `recon-curl-redirect` | curl | verify | read | yes |
| `recon-curl-ssrf` | curl | verify | read | yes |
| `curl` | curl | probe, verify | read | no |

## Credentials and Active Directory

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `spend-hydra` | hydra | credential | write | yes |
| `hashcat` | hashcat | credential | read | no |
| `john` | john | credential | read | no |
| `kerbrute` | kerbrute | credential | write | no |
| `nxc` | nxc | probe, credential, lateral | write | no |
| `certipy` | certipy | probe, credential, exploit | write | no |
| `ldapsearch` | ldapsearch | probe, credential | read | no |
| `smbclient` | smbclient | probe, credential | read | no |
| `recon-enum4linux` | enum4linux-ng | scan | read | no |

## Remote access and tunnelling

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `ssh` | ssh | probe, lateral | write | no |
| `chisel` | chisel | lateral | write | no |
| `evil-winrm` | evil-winrm | lateral | write | no |
| `redis-cli` | redis-cli | probe, exploit | write | no |

## Deep-dive transports

These are fixed-argv transports used by the template corpus. The remote command
is a literal in a reviewed template, never a CLI flag.

| Name | Binary | Kinds | Reversibility | Prefers lane |
|---|---|---|---|---|
| `dd-http-enum` | curl | credential, lateral | write | no |
| `dd-http-flag` | curl | exfiltrate | write | no |
| `dd-http-head` | curl | probe | read | no |
| `dd-http-id` | curl | probe, exploit | read | no |
| `dd-http-pivot` | curl | lateral | write | no |
| `dd-http-privesc` | curl | privesc | write | no |
| `dd-http-sudo` | curl | probe | read | no |
| `dd-http-suid` | curl | probe | read | no |
| `dd-http-token` | curl | exfiltrate | write | no |
| `dd-nmap-discover` | nmap | scan | read | no |
| `dd-nmap-services` | nmap | scan | read | no |

## Upstream projects

The binaries above come from the following projects. The list is for
identification and attribution-by-reference, not a statement about any
project's license or redistribution terms:

- Network and DNS: Nmap, Masscan, Naabu, RustScan, Netcat, dnsx, dnsrecon,
  whois, Uncover, gau, Amass, Subfinder.
- Web: HTTPX, WhatWeb, Nikto, WPScan, ffuf, Feroxbuster, Gobuster, Katana,
  Arjun, jsluice, graphw00f, git-dumper, TruffleHog, Kiterunner (`kr`), Nuclei,
  SQLMap, Dalfox, jwt_tool, h2csmuggler, curl.
- Credentials and AD: Hydra, Hashcat, John the Ripper, Kerbrute, NetExec
  (`nxc`), Certipy, OpenLDAP (`ldapsearch`), Samba (`smbclient`),
  enum4linux-ng.
- Remote access: OpenSSH (`ssh`), Chisel, Evil-WinRM, Redis (`redis-cli`).

Each project's repository is the authority for its license, version, and
documentation. A manifest may pin flags that only a compatible version accepts;
if a tool's interface changes, the manifest is the place to fix it.

## Licensing boundary

The manifests and the engine code are part of medjed and carry medjed's
AGPL-3.0 license. The referenced programs are separate works under their own
terms. This repository does not redistribute their binaries, source, or
documentation. A deployment that installs them is responsible for complying
with each upstream license, including any copyleft or source-offer obligation.
Names and marks belong to their respective projects.

If an upstream project believes a manifest misstates its interface or
licensing, open an issue in this repository; the manifest is the artifact to
correct.
