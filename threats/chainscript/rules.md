# Rules covering ChainScript

| Behaviour | Rule |
|---|---|
| ClickFix `msiexec` command with modifier letters (process) | [`proc_creation_win_msiexec_non_ascii_switch`](../../sigma/windows/process_creation/proc_creation_win_msiexec_non_ascii_switch.yml) |
| The same command stored in RunMRU | [`registry_set_win_runmru_msiexec_non_ascii`](../../sigma/windows/registry_set/registry_set_win_runmru_msiexec_non_ascii.yml) |
| Run key written by `node.exe` through `reg.exe` | [`proc_creation_win_node_reg_add_run_key`](../../sigma/windows/process_creation/proc_creation_win_node_reg_add_run_key.yml) |
| `wscript.exe` starting the bundled `node.exe` | [`proc_creation_win_wscript_spawn_node_agent`](../../sigma/windows/process_creation/proc_creation_win_wscript_spawn_node_agent.yml) |
| Host fingerprinting through PowerShell | [`proc_creation_win_node_powershell_host_fingerprint`](../../sigma/windows/process_creation/proc_creation_win_node_powershell_host_fingerprint.yml) |
| Form keylogger script | [`proc_creation_win_powershell_sta_wra_form_keylogger`](../../sigma/windows/process_creation/proc_creation_win_powershell_sta_wra_form_keylogger.yml) |
| Temp artifacts (`wa-kill-*.cmd`, `wra-form-keylogger-*.ps1`) | [`file_event_win_chainscript_temp_artifacts`](../../sigma/windows/file_event/file_event_win_chainscript_temp_artifacts.yml) |
| Install files (`install-meta.json`, launcher) | [`yara/chainscript.yar`](../../yara/chainscript.yar) |
