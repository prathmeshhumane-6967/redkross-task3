/*
    conceptual_worm.yar
    ------------------------------------------------------------------
    Author : Prathmesh Humane (Intern 2414) - RedKross Research Foundation
    Purpose: DEFENSIVE, CONCEPTUAL detection logic for self-propagating
             worm behaviour, written for Milestone Task 3.

    ⚠️  CONCEPTUAL / EXPERIMENTAL — NOT PRODUCTION-READY.
        These rules match generic patterns (strings like "connect",
        "CopyFile", port numbers) that ALSO appear in legitimate admin,
        networking, and backup tools. Expect false positives.
        Tune on real samples and your own baseline before any live use.
        Do NOT use these rules to build or test functional malware.
    ------------------------------------------------------------------
*/

rule Conceptual_SelfPropagating_Worm
{
    meta:
        author      = "Intern 2414 - RedKross"
        description = "Heuristic: bundles network scanning + self-copy indicators"
        topic       = "Shared worm kill chain (all four variants)"
        status      = "experimental"
        note        = "Conceptual/defensive - expect false positives, tune before use"

    strings:
        // --- scanning / network discovery indicators ---
        $scan1 = "connect"      ascii nocase
        $scan2 = "/24"          ascii            // subnet notation
        $scan3 = "socket"       ascii nocase

        // --- self-copy / lateral tool transfer indicators ---
        $copy1 = "CopyFile"     ascii nocase
        $copy2 = "scp "         ascii
        $copy3 = "WriteFile"    ascii nocase

        // --- target service indicators ---
        $svc_smb    = "445"     ascii            // SMB   (Patch-Aware)
        $svc_telnet = "23"      ascii            // Telnet(IoT)
        $svc_ssh    = "22"      ascii            // SSH   (IoT/Cloud)

    condition:
        2 of ($scan*) and 1 of ($copy*) and 1 of ($svc_*)
}

rule Conceptual_IoT_DefaultCred_Worm
{
    meta:
        author      = "Intern 2414 - RedKross"
        description = "Heuristic: embedded default-credential list + Telnet/SSH scanning (Mirai-style)"
        topic       = "Topic 4 - AI IoT Propagation Worm"
        status      = "experimental"
        note        = "Default-cred strings also appear in security test tools - tune before use"

    strings:
        $c1 = "admin:admin"     ascii nocase
        $c2 = "root:root"       ascii nocase
        $c3 = "root:12345"      ascii
        $c4 = "support:support" ascii nocase
        $t1 = "telnet"          ascii nocase
        $t2 = "2323"            ascii            // alt Telnet port used by Mirai

    condition:
        2 of ($c*) and 1 of ($t*)
}
