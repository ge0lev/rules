# rules

Detection content (Sigma, YARA) and IOCs from my malware analysis write-ups.

Everything here is derived from independently sourced public samples. No employer or MSSP telemetry is used anywhere in this repository.

## Layout

| Path | Contents |
|---|---|
| `sigma/windows/<logsource>/` | Sigma rules, named like SigmaHQ (`proc_creation_win_*`, `registry_set_win_*`, `file_event_win_*`) |
| `yara/` | YARA rules |
| `threats/<family>/` | Per-threat notes, `iocs.csv` and `rules.md` (links to the rules, no copies) |

## Rule index

`Tested` says how a rule was checked. "Untested" means it has been validated for syntax only.

| Rule | Type | ATT&CK | Log source | Status | Tested | Write-up |
|---|---|---|---|---|---|---|
| `proc_creation_win_msiexec_non_ascii_switch` | Sigma | T1204.004, T1218.007 | process_creation | experimental | Chainsaw on a Sysmon log from a lab VM | ChainScript |
| `registry_set_win_runmru_msiexec_non_ascii` | Sigma | T1204.004, T1218.007 | registry_set (Sysmon 13) | experimental | Chainsaw on a Sysmon log from a lab VM | ChainScript |
| `proc_creation_win_node_reg_add_run_key` | Sigma | T1547.001 | process_creation | experimental | Untested | ChainScript |
| `proc_creation_win_wscript_spawn_node_agent` | Sigma | T1059.007, T1547.001 | process_creation | experimental | Untested | ChainScript |
| `proc_creation_win_node_powershell_host_fingerprint` | Sigma | T1082, T1016 | process_creation | experimental | Untested | ChainScript |
| `proc_creation_win_powershell_sta_wra_form_keylogger` | Sigma | T1056 | process_creation | experimental | Untested | ChainScript |
| `file_event_win_chainscript_temp_artifacts` | Sigma | T1070.004, T1056 | file_event (Sysmon 11) | experimental | Untested | ChainScript |
| `ChainScript_InstallMeta_JSON` | YARA | - | file content | experimental | Against the real files of the samples | ChainScript |
| `ChainScript_Launcher` | YARA | - | file content | experimental | Against the real files of the samples | ChainScript |

## Validating locally

```
pip install sigma-cli
sigma check sigma/
yara yara/chainscript.yar <folder with the files to scan>
```

To test a Sigma rule against real events without a SIEM, run [Chainsaw](https://github.com/WithSecureLabs/chainsaw) on an exported `.evtx` file from a lab VM.

## Conventions

- Defanged IOCs (`hxxps`, `[.]`) in `iocs.csv`. Refang before use.
- No malware samples or binaries in this repository.
- Pin links from write-ups to a commit or tag, not to `main`.

## License

MIT, see [LICENSE](LICENSE).
