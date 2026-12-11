# Recon rule corpus

Converted from the original recon rule corpus (48 files: 2 chain, 15 context,
5 scan, 15 tech, 11 vuln). Every rule is a flat
`R-*.json` file in this directory and every action is typed: no rule carries a
free-form `cmd`.

## Rule schema

A rule has exactly these fields:

```json
{
  "id": "R-...",
  "name": "...",
  "category": "chain|context|scan|tech|vuln",
  "when": {"all": [{"fact": "url", "op": "matches", "value": "^https?://"}]},
  "then": {
    "hypothesis": "...",
    "actions": [
      {"instrument": "recon-curl", "kind": "probe",
       "params": {"timeout": 8}, "target": "{url}/robots.txt",
       "timeout": 30, "requires": ["ua"]}
    ],
    "on_hit_class": null,
    "priority": {"impact": 0.2, "cost": 0.1}
  }
}
```

`when` is an `all`/`any` tree of leaves with `fact`, `op` and `value`. The ops
are the plan's set: `eq`, `ne`, `contains`, `not_contains`, `matches`, `in`,
`exists`, `gt`, `lt`, `gte`, `lte`. An action names a `recon-*` instrument, a
kind from the kernel's closed vocabulary, a target template, declared
parameters, an optional timeout and optional context requirements. The rule
loader refuses an unknown instrument, kind or parameter.

Target templates use one of the forms the renderer parses into a kernel
`Target`: `{url}`, `{url}/<literal path>`, `{host}`,
`https://{host}:{port}/`, `{scheme}://{host}:{port}/`, or a literal absolute
URL for the fixed IMDS endpoint. A path suffix lives in the target template,
never inside a manifest argv token, because the renderer only substitutes a
whole token. The SSRF rule targets `{url}` (the asset the finding belongs to)
and passes the confirmed injection URL as a `target_url` parameter, because
the typed target vocabulary has no `{ssrf_url}` form.

## Context requirements

The engine supplies these values or skips the action with a recorded reason;
there is no silent drop.

| Context key | Meaning | Rules that require it |
|---|---|---|
| `domain` | Registrable domain for DNS, subdomain, history and whois lookups. | `R-RECON-DNSRECON-001`, `R-RECON-GAU-001`, `R-RECON-SUB-001`, `R-RECON-UNCOVER-001`, `R-RECON-WHOIS-001` |
| `out` | Per-hypothesis artifact directory for downloaded files. | `R-CHAIN-ACTUATOR-HEAPDUMP`, `R-TECH-BACKUP-001`, `R-TECH-GIT-001` |
| `param` | Confirmed hidden parameter from a response-difference finding. | `R-VULN-CMDI-PROBE-001`, `R-VULN-CRLF-PROBE-001`, `R-VULN-HIDDEN-PARAM-001`, `R-VULN-SSTI-PROBE-001` |
| `ssrf_param` | Query parameter that proved injectable. | `R-VULN-SSRF-CHAIN-001` |
| `ssrf_url` | Base URL of the confirmed SSRF injection point; the rule appends `ssrf_param`. | `R-VULN-SSRF-CHAIN-001` |
| `tampered` | Tampered JWT emitted by the preceding `jwt_tool` action. | `R-CHAIN-JWT-ALG-NONE` |
| `token` | JWT observed on the asset. | `R-CHAIN-JWT-ALG-NONE`, `R-TECH-JWT-001` |
| `ua` | User-Agent header value supplied by the engine; never a tool default. | `R-BOOT-DETECT-001`, `R-BOOT-SCAN-001`, `R-BOOT-URL-001`, `R-CHAIN-ACTUATOR-HEAPDUMP`, `R-CHAIN-JWT-ALG-NONE`, `R-CTX-CLOUD-001`, `R-CTX-CRAWL-001`, `R-CTX-FFUF-403-001`, `R-CTX-JS-001`, `R-CTX-ROBOTS-001`, `R-CTX-WAF-001`, `R-SCAN-VPN-PORTAL-001`, `R-SCAN-VSPHERE-SDK-001`, `R-SCAN-VSPHERE-UI-001`, `R-TECH-AI-CONSOLE-001`, `R-TECH-BACKUP-001`, `R-TECH-GIT-001`, `R-TECH-GRAPHQL-001`, `R-TECH-GRAPHW00F-001`, `R-TECH-JENKINS-001`, `R-TECH-JWT-001`, `R-TECH-LLM-SESSION-001`, `R-TECH-LOG4J-001`, `R-TECH-PARAM-001`, `R-TECH-SPRING-001`, `R-TECH-SWAGGER-001`, `R-TECH-WORDPRESS-001`, `R-VULN-CMDI-PROBE-001`, `R-VULN-CORS-PROBE-001`, `R-VULN-CRLF-PROBE-001`, `R-VULN-CSRF-PROBE-001`, `R-VULN-HIDDEN-PARAM-001`, `R-VULN-LFI-001`, `R-VULN-REDIRECT-001`, `R-VULN-SQLI-VERIFY-001`, `R-VULN-SSRF-CHAIN-001`, `R-VULN-SSTI-PROBE-001`, `R-VULN-XSS-VERIFY-001` |
| `wordlist_dir` | Wordlist root; the rule appends `common-paths.txt`. | `R-CTX-FFUF-403-001` |

`param` and `tampered` are producer keys inherited from the original corpus. `param` comes
from a confirmed hidden-parameter finding. `tampered` is the token emitted by
the preceding `jwt_tool` action; the typed schema has no `depends_on` field, so
the second action declares `requires: ["tampered"]` and is skipped when the
producer did not run. This keeps the corpus complete without pretending the
engine can invent the value.

## Original command to typed action

Every original action is mapped below. The original command is shown verbatim;
the typed action names the instrument, kind and target. Parameters are visible
in the rule file.

| Rule | Original command | Typed action |
|---|---|---|
| `R-CHAIN-ACTUATOR-HEAPDUMP` | `curl -sS -f -A '{ua}' --max-filesize 2G -o {out}/heapdump.hprof {url}/actuator/heapdump` | `recon-curl` / probe / `{url}/actuator/heapdump` |
| `R-CHAIN-ACTUATOR-HEAPDUMP` | `trufflehog filesystem {out}/heapdump.hprof --json --no-verification` | `recon-trufflehog` / scan / `{host}` |
| `R-CHAIN-JWT-ALG-NONE` | `jwt_tool {token} -X a` | `recon-jwt_tool` / verify / `{url}` |
| `R-CHAIN-JWT-ALG-NONE` | `curl -sS -m 10 -A '{ua}' -H 'Authorization: Bearer {tampered}' {url}/api/me` | `recon-curl` / verify / `{url}/api/me` |
| `R-CTX-CLOUD-001` | `curl -sS -m 5 -A '{ua}' http://169.254.169.254/latest/meta-data/` | `recon-curl` / probe / `http://169.254.169.254/latest/meta-data/` |
| `R-CTX-CRAWL-001` | `katana -u {url} -silent -d 3 -jc -c 2 -rl 2 -rlm 60 -iqp -fsu -timeout 10 -H 'User-Agent: {ua}'` | `recon-katana` / scan / `{url}` |
| `R-CTX-FFUF-403-001` | `ffuf -u {url}/FUZZ -w {wordlist_dir}/common-paths.txt -mc 200,201,204,301,302 -t 2 -p 0.5-2.0 -timeout 10 -H 'User-Agent: {ua}' -json -noninteractive` | `recon-ffuf` / scan / `{url}/FUZZ` |
| `R-CTX-JS-001` | `jsluice urls -H 'User-Agent: {ua}' {url}` | `recon-jsluice` / probe / `{url}` |
| `R-CTX-ROBOTS-001` | `curl -sS -m 8 -H 'User-Agent: {ua}' {url}/robots.txt` | `recon-curl` / probe / `{url}/robots.txt` |
| `R-CTX-SMB-001` | `enum4linux-ng -A -t 15 {host}` | `recon-enum4linux` / scan / `{host}` |
| `R-CTX-WAF-001` | `curl -m 8 -sS -D - -o /dev/null -H 'User-Agent: {ua}' {url}` | `recon-curl` / probe / `{url}` |
| `R-RECON-AI-PORTS-001` | `nmap -sT -sV --version-intensity 2 -T2 -Pn -p 1234,3001,3080,4000,7860,8786,8787,8788,8789,11434,18899 --max-rate 20 --scan-delay 1s --host-timeout 120s -oX - {host}` | `recon-nmap` / scan / `{host}` |
| `R-RECON-DNSRECON-001` | `dnsrecon -d {domain} -t std -a --threads 1 --disable_check_recursion --disable_check_bindversion` | `recon-dnsrecon` / probe / `{host}` |
| `R-RECON-DNSX-001` | `dnsx -silent -duc -l {host}` | `recon-dnsx` / probe / `{host}` |
| `R-RECON-GAU-001` | `gau --subs {domain}` | `recon-gau` / probe / `{host}` |
| `R-RECON-NMAP-001` | `nmap -sT -sV --version-intensity 2 -T2 -Pn --top-ports 100 --max-rate 30 --scan-delay 500ms --host-timeout 180s -oX - {host}` | `recon-nmap` / scan / `{host}` |
| `R-RECON-SUB-001` | `subfinder -d {domain} -silent` | `recon-subfinder` / probe / `{host}` |
| `R-RECON-SUB-001` | `amass enum -passive -timeout 3 -d {domain}` | `recon-amass` / probe / `{host}` |
| `R-RECON-UNCOVER-001` | `uncover -silent -duc -j -q 'domain="{domain}"' -rl 5 -l 50` | `recon-uncover` / probe / `{host}` |
| `R-RECON-WHOIS-001` | `whois {domain}` | `recon-whois` / probe / `{host}` |
| `R-BOOT-DETECT-001` | `nuclei -u {url} -jsonl -duc -id jwt-token,graphql-detect,graphiql-detect -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-BOOT-SCAN-001` | `nuclei -u {url} -jsonl -severity high,critical -rl 5 -c 2 -bs 5 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-SCAN-VPN-PORTAL-001` | `nuclei -u https://{host}:{port}/ -jsonl -duc -id citrix-adc-gateway-panel,netscaler-gateway,netscaler-aaa-login,ivanti-connect-secure-panel,pulse-secure-panel,globalprotect-panel,cisco-asa-panel,sonicwall-sslvpn-panel,fortinet-fortigate-panel,fortios-panel -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `https://{host}:{port}/` |
| `R-SCAN-VSPHERE-SDK-001` | `nuclei -u https://{host}:{port}/ -jsonl -duc -id vmware-detect -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `https://{host}:{port}/` |
| `R-SCAN-VSPHERE-UI-001` | `nuclei -u https://{host}:{port}/ -jsonl -duc -id esxi-system,vmware-detect -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `https://{host}:{port}/` |
| `R-BOOT-URL-001` | `httpx -silent -status-code -tech-detect -http2 -json -random-agent=false -H 'User-Agent: {ua}' -u {url}` | `recon-httpx` / probe / `{url}` |
| `R-TECH-AI-CONSOLE-001` | `nuclei -u {url} -jsonl -duc -id ollama-llm-panel,vllm-api-detect,lmstudio-panel,localgpt-panel,koboldai-panel,openllm-panel,privategpt-detect,openhands-panel,agentgpt-panel,superagi-panel,letta-panel,cognita-panel,flowise-panel,dify-panel,anythingllm-panel,chatbot-ui-panel,fastgpt-panel,librechat-login-panel,ragflow-panel -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-BACKUP-001` | `curl -sS -L -m 90 -H 'User-Agent: {ua}' -o {out}/backup.bin {url}` | `recon-curl` / probe / `{url}` |
| `R-TECH-BACKUP-001` | `trufflehog filesystem {out}/backup.bin --json --no-verification` | `recon-trufflehog` / scan / `{host}` |
| `R-TECH-GIT-001` | `git-dumper -u '{ua}' -j 1 -t 20 -r 2 {url}/.git {out}` | `recon-git-dumper` / scan / `{url}/.git` |
| `R-TECH-GIT-001` | `trufflehog filesystem {out} --json --no-verification` | `recon-trufflehog` / scan / `{host}` |
| `R-TECH-GRAPHQL-001` | `nuclei -jsonl -u {url} -tags graphql -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-GRAPHW00F-001` | `graphw00f -d -f -t {url} -u '{ua}' -T 10` | `recon-graphw00f` / probe / `{url}` |
| `R-TECH-HTTP2-001` | `h2csmuggler -x {url} -t -m 10` | `recon-h2csmuggler` / verify / `{url}` |
| `R-TECH-JENKINS-001` | `nuclei -jsonl -u {url} -tags jenkins -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-JWT-001` | `jwt_tool {token} -b -X i` | `recon-jwt_tool` / verify / `{url}` |
| `R-TECH-JWT-001` | `nuclei -jsonl -u {url} -tags jwt -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-LLM-SESSION-001` | `nuclei -u {url} -jsonl -duc -id claude-code-agents,claude-settings-exposure,vscode-mcp-json,exposed-mcp-server,exposed-mcp-sse-server,llms-file-enum,a2a-agent-card-enum -rl 2 -c 1 -bs 2 -timeout 10 -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-LOG4J-001` | `nuclei -jsonl -u {url} -tags log4j,rce -severity critical -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-PARAM-001` | `arjun -u {url} --headers 'User-Agent: {ua}'` | `recon-arjun` / scan / `{url}` |
| `R-TECH-SPRING-001` | `httpx -silent -status-code -json -random-agent=false -H 'User-Agent: {ua}' -u {url}/actuator/env` | `recon-httpx` / probe / `{url}/actuator/env` |
| `R-TECH-SPRING-001` | `nuclei -jsonl -u {url} -tags springboot,actuator -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-TECH-SWAGGER-001` | `kr scan {url} -A api --user-agent '{ua}' -o json --delay 100ms -x 2` | `recon-kr` / scan / `{url}` |
| `R-TECH-SWAGGER-001` | `arjun -u {url} --headers 'User-Agent: {ua}'` | `recon-arjun` / scan / `{url}` |
| `R-TECH-WORDPRESS-001` | `wpscan --url {url} --enumerate vp,vt,u --user-agent '{ua}' --format json --no-banner --no-update --max-threads 2 --throttle 500` | `recon-wpscan` / scan / `{url}` |
| `R-TECH-WORDPRESS-001` | `nuclei -jsonl -u {url} -tags wordpress -rl 5 -c 2 -bs 5 -timeout 10 -duc -H 'User-Agent: {ua}'` | `recon-nuclei` / scan / `{url}` |
| `R-VULN-CMDI-PROBE-001` | `curl -sS -m 10 -A '{ua}' '{url}&{param}=%3Becho%20%24%28%281339*1339%29%29'` | `recon-curl` / verify / `{url}` |
| `R-VULN-CORS-PROBE-001` | `curl -sS -i -m 10 -A '{ua}' -H 'Origin: https://cors-probe.invalid' '{url}'` | `recon-curl` / verify / `{url}` |
| `R-VULN-CRLF-PROBE-001` | `curl -sS -i -m 10 -A '{ua}' '{url}&{param}=%0d%0aX-Crlf-Split-Marker:%20crlf-split-sentinel'` | `recon-curl` / verify / `{url}` |
| `R-VULN-CSRF-PROBE-001` | `curl -sS -i -m 10 -A '{ua}' -H 'X-Form-Protection-Audit: passive-form-audit' '{url}'` | `recon-curl` / verify / `{url}` |
| `R-VULN-HIDDEN-PARAM-001` | `sqlmap -u {url}&{param}=1* --batch --level=2 --risk=1 --technique=BE --threads=1 --delay=1 --user-agent {ua}` | `recon-sqlmap` / verify / `{url}` |
| `R-VULN-HIDDEN-PARAM-001` | `dalfox url {url}&{param}=1 -p {param} --skip-discovery --no-spinner --user-agent {ua} --delay 2000` | `recon-dalfox` / verify / `{url}` |
| `R-VULN-LFI-001` | `curl -sS -m 10 -A '{ua}' {url}?file=/proc/self/environ` | `recon-curl` / verify / `{url}` |
| `R-VULN-REDIRECT-001` | `curl -sSI -o /dev/null -w '%{redirect_url}' -H 'User-Agent: {ua}' '{url}?redirect=https://redirect-probe.invalid/'` | `recon-curl-redirect` / verify / `{url}` |
| `R-VULN-SQLI-VERIFY-001` | `sqlmap -u {url} --batch --level=2 --risk=1 --technique=BE --threads=1 --delay=1 --user-agent {ua}` | `recon-sqlmap` / verify / `{url}` |
| `R-VULN-SSRF-CHAIN-001` | `curl -sS -m 10 -A '{ua}' '{ssrf_url}?{ssrf_param}=http://169.254.169.254/latest/meta-data/'` | `recon-curl-ssrf` / verify / `{url}` |
| `R-VULN-SSTI-PROBE-001` | `curl -sS -m 10 -A '{ua}' '{url}&{param}=%7B%7B1337*1337%7D%7D'` | `recon-curl` / verify / `{url}` |
| `R-VULN-XSS-VERIFY-001` | `dalfox url {url} --no-spinner --user-agent '{ua}' --delay 500` | `recon-dalfox` / verify / `{url}` |

## Manifests

The 25 tools named by the corpus each have a `recon-*` manifest. Two more
`recon-curl` variants exist for the redirect and SSRF actions, which need a
fixed write-out token and an injection-base URL respectively; see the
conversion decisions. The prefix is mandatory: `nmap`, `httpx`, `nuclei` and
`hydra` are kernel built-ins, and `curl`, `ffuf`, `sqlmap`, `subfinder` and
`wpscan` already exist as manifests. The kernel refuses a manifest that
redefines any of them.

| Instrument | Kinds | Reversibility | Prefers lane |
|---|---|---|---|
| `recon-amass` | probe | read | no |
| `recon-arjun` | scan | read | yes |
| `recon-curl` | probe, verify | read | yes |
| `recon-curl-redirect` | verify | read | yes |
| `recon-curl-ssrf` | verify | read | yes |
| `recon-dalfox` | verify | write | yes |
| `recon-dnsrecon` | probe | read | no |
| `recon-dnsx` | probe | read | no |
| `recon-enum4linux` | scan | read | no |
| `recon-ffuf` | scan | read | yes |
| `recon-gau` | probe | read | no |
| `recon-git-dumper` | scan | read | yes |
| `recon-graphw00f` | probe | read | yes |
| `recon-h2csmuggler` | verify | write | yes |
| `recon-httpx` | probe | read | yes |
| `recon-jsluice` | probe | read | no |
| `recon-jwt_tool` | verify | read | no |
| `recon-katana` | scan | read | yes |
| `recon-kr` | scan | read | yes |
| `recon-nmap` | scan | read | no |
| `recon-nuclei` | scan, verify | write | yes |
| `recon-sqlmap` | verify, exploit | write | yes |
| `recon-subfinder` | probe | read | no |
| `recon-trufflehog` | scan | read | no |
| `recon-uncover` | probe | read | no |
| `recon-whois` | probe | read | no |
| `recon-wpscan` | scan, verify | read | yes |

`prefers_lane` is advice for the egress plane, never a gate. Reversibility is
conservative: `nuclei`, `dalfox`, `sqlmap` and `h2csmuggler` are `write`;
everything else is `read`.

## Conversion decisions

- **Stealth variants dropped.** 26 original actions carried `cmd_stealth`.
  The typed schema has no stealth field; pacing belongs to the kernel/RoE
  (opsec), not to a second command string. The normal variant is encoded.
- **`detection_risk`, `chain_hint`, `depends_on`, `obs_url`, `runtime`
  dropped.** The plan's rule and action schemas have no fields for them.
  Dependencies survive as action order; `obs_url` is reconstructible from the
  target and parameters; the container runtime is a kernel sandbox decision.
- **`intersects` converted.** `R-CTX-SMB-001` becomes `any` of three
  `contains` leaves, one per service name.
- **`not` converted.** `R-RECON-DNSX-001` uses `not_contains "://"`; the
  static-asset exclusion in `R-BOOT-URL-001` becomes a negative-lookahead
  `matches`.
- **Query suffixes use `curl --get --data-urlencode`.** The kernel `Target` has
  no query field, so a `?`/`&` suffix cannot ride in the target template. The
  decoded parameter value is identical to the original payload.
- **Two dedicated curl variants.** `recon-curl-redirect` fixes
  `-I -o /dev/null -w '%{redirect_url}'` in its argv, because the rule loader
  reads `{redirect_url}` inside a parameter value as an undeclared placeholder.
  `recon-curl-ssrf` takes the confirmed injection base URL as a required
  `target_url` parameter while the action target stays `{url}`, because the
  typed target vocabulary has no `{ssrf_url}` form. The base URL is the right
  input: appending `&param=` to a finding URL that already carries a query
  would create a second query, which is the defect the original bridge fixed.
- **Response-header oracles keep `-i`.** The CORS, CRLF and CSRF probes read
  response headers, so their curl actions set the typed `include_headers` bool.
  The original `-A '{ua}'` becomes the `headers` parameter on every action.
- **Download destinations are typed `out` params.** `recon-curl` and
  `recon-git-dumper` expose the destination as `out`; the rule supplies
  `{out}/...` or `{out}` and declares `requires: ["out"]`.
- **`dnsx -l {host}` corrected to `dnsx -d {host}`.** `-l` expects a file; the
  original passed a host, which would try to open a file named after the host.
- **Path suffixes are structured.** `{url}/robots.txt`, `{url}/.git`,
  `{url}/FUZZ` and the actuator paths live in the action `target`; the kernel
  appends `Target.Path` to the URL. No manifest argv token contains
  `{url}/...`, so the renderer never has to substitute inside a token.
- **`jsluice urls` caveat.** jsluice reads JavaScript from a file or stdin, not
  from a URL. The original rule passed a URL; the typed action preserves that
  invocation. A live run would show jsluice treating the URL as a path. The
  corpus keeps the original shape rather than inventing a fetch step the
  engine cannot express.
- **Existing manifests untouched.** `instruments/` outside `recon-*` is owned
  by other units. Some of those manifests have a literal flag before a
  parameter that also declares the same `flag`, which renders the flag twice;
  the recon manifests never do this.

## Known limits

- **SSRF parameter scope.** `recon-curl-ssrf` sends its request to the
  `target_url` parameter, while the kernel's scope gate judges the action
  `Target` (`{url}`). The engine must populate `ssrf_url` only from a confirmed
  finding on the same asset; a future kernel change should parse and
  scope-check URL-like parameters before execution.
- **Kernel path support.** The corpus relies on `urlFor` appending
  `Target.Path`; the kernel in this tree does. An older kernel that ignores the
  path would render the authority only.
- **`jsluice urls` input.** The original rule passes a URL to a command that
  expects a file or stdin. The corpus preserves the original invocation and
  does not invent a fetch step the engine cannot express.
- **Existing `instruments/ffuf.json`.** It contains `{url}/FUZZ` inside one
  argv token, which the kernel does not substitute. The recon corpus avoids
  that shape; the pre-existing manifest is outside this unit's ownership.
- **Literal IMDS target is out of target scope.** `R-CTX-CLOUD-001` addresses
  `169.254.169.254` directly, because the original rule probes the execution
  environment's metadata service. A target-only RoE denies that address at the
  scope gate; the rule is preserved for an engagement that explicitly
  authorizes link-local metadata, and it is not target evidence.

## Validation

```sh
PYTHONPATH=recon python3 -m unittest discover -s recon/tests -t recon \
    -p 'test_rule_corpus.py'
cd kernel && go run ./cmd/medjed instruments --instruments ../instruments
```

The test refuses unknown fields, duplicate rule IDs, missing or duplicate
manifests, built-in redefinitions, undeclared parameters, unsupported kinds,
targets outside the allowed forms, requires keys outside the allowed set, and
free-form command fields.
