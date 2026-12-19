rule ChainScript_InstallMeta_JSON
{
    meta:
        description = "ChainScript build metadata file (install-meta.json): fixed key set, values change per build"
        author = "ge0lev"
        date = "2026-12-02"
        status = "experimental"
        reference = "https://ge0lev.github.io/"

    strings:
        $k1 = "\"folderName\"" ascii wide
        $k2 = "\"taskName\"" ascii wide
        $k3 = "\"appName\"" ascii wide
        $k4 = "\"launcherType\"" ascii wide
        $k5 = "\"entryScript\"" ascii wide
        $k6 = "\"configStore\"" ascii wide
        $k7 = "\"launcherVbs\"" ascii wide
        $k8 = "\"buildSeed\"" ascii wide
        $k9 = "\"autostartVersion\"" ascii wide

    condition:
        filesize < 4KB and $k6 and $k8 and 5 of them
}

rule ChainScript_Launcher
{
    meta:
        description = "ChainScript launcher (launch.js or the launcher VBS): AGENT_* environment variables and --task handling"
        author = "ge0lev"
        date = "2026-12-02"
        status = "experimental"
        reference = "https://ge0lev.github.io/"

    strings:
        $a1 = "AGENT_ANCHOR" ascii wide
        $a2 = "AGENT_RUNTIME" ascii wide
        $a3 = "AGENT_APP" ascii wide
        $a4 = "AGENT_CONFIG" ascii wide
        $a5 = "AGENT_TOOLS" ascii wide
        $b1 = "install-meta.json" ascii wide
        $b2 = "--task" ascii wide
        $b3 = "--run-wrapper" ascii wide
        $b4 = "winmgmts:" ascii wide

    condition:
        filesize < 10KB and all of ($a*) and 2 of ($b*)
}
