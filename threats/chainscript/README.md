# ChainScript

Node.js RAT delivered through ClickFix lures and trojanized MSI installers. Tracked publicly as ChainScript (Blackpoint Cyber); individual builds carry random names (ComponentTask33, Azure30, Saffron24, ...).

- Write-up: [From Win+R to ChainScript (or Azure30): Tracing a ClickFix Chain and a Node.js RAT Through Three Builds](https://ge0lev.github.io/posts/chainscript-clickfix-nodejs-rat-new-build/)
- Build covered: `Saffron24-47ed01bb.msi` (built 25 November 2026)
- Other public research: Justice-Hammer RES-0007, Blackpoint Cyber, ThreatHunter.ai (links in the write-up)

## Files

| File | Purpose |
|---|---|
| `iocs.csv` | One IOC per line, typed. `group` is `this_sample` or `related` (other builds and campaigns). Defanged. |
| `rules.md` | The rules that cover this threat |

Infrastructure for this family rotates quickly. Prefer the behavioural rules to the network IOCs for long-term detection.
