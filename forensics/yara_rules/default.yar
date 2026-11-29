rule Mimikatz { meta: description="Mimikatz credential dumper" strings: $a="mimikatz" nocase $b="sekurlsa" nocase condition: any of them }
rule CobaltStrike { meta: description="Cobalt Strike Beacon" strings: $a="beacon" nocase $b="cobalt" nocase condition: 2 of them }
rule PowerShell_Empire { strings: $a="powershell -enc" nocase $b="Invoke-Mimikatz" nocase condition: any of them }
rule Suspicious_PE { condition: uint16(0)==0x5A4D }
rule Ransomware_Note { strings: $a="YOUR FILES HAVE BEEN ENCRYPTED" nocase $b="bitcoin" nocase condition: any of them }
rule Ransomware_Generic { strings: $a="decrypt" nocase $b="bitcoin" nocase $c="ransom" nocase condition: 2 of them }
