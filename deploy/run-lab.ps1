# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# Boot the whole IMS core as separate local processes (Windows).
# Same topology as docker-compose.yml; env-var wiring only.
# Stop everything with: Get-Job | Stop-Job; Get-Job | Remove-Job

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

Write-Host "building..."
go build -o bin/ ./cmd/...

$common = @{
    IMS_HOME_DOMAIN = 'ims.local'
    STATE_ENDPOINT  = 'http://127.0.0.1:7000'
    IMS_DNS_SERVER  = '127.0.0.1:5399'
    IMS_ENUM_ZONE   = 'e164.arpa'
}

function Start-NF([string]$name, [hashtable]$env) {
    $all = $common + $env
    Start-Job -Name $name -ScriptBlock {
        param($exe, $envs)
        foreach ($k in $envs.Keys) { Set-Item "env:$k" $envs[$k] }
        & $exe
    } -ArgumentList "$using:root\bin\$name.exe", $all | Out-Null
    Write-Host "started $name"
}

# Order matters the way the lifecycle manager's StartRetryFor would
# absorb it — statestore and HSS first keeps the log quiet.
Start-NF statestore @{ STATESTORE_ADDR = ':7000' }
Start-NF hss        @{ HSS_CX_ADDR = ':3868'; HSS_PROVISION_FILE = "$root\deploy\provision.sample.json" }
Start-NF enumdns    @{ ENUMDNS_ADDR = '127.0.0.1:5399'; ENUM_ZONE_FILE = "$root\deploy\enum-zone.sample.json" }
Start-NF mgcf       @{ MGCF_SIP_PORT = '5065' }
Start-NF bgcf       @{ BGCF_SIP_PORT = '5064'; BGCF_ROUTES = '*=sip:127.0.0.1:5065' }
Start-NF scscf      @{ SCSCF_SIP_PORT = '5062'; SCSCF_HSS_ADDR = '127.0.0.1:3868'; SCSCF_ICSCF_URI = 'sip:127.0.0.1:5061;lr'; SCSCF_BGCF_URI = 'sip:127.0.0.1:5064;lr' }
Start-NF icscf      @{ ICSCF_SIP_PORT = '5061'; ICSCF_HSS_ADDR = '127.0.0.1:3868'; ICSCF_SCSCF_SET = 'sip:127.0.0.1:5062' }
Start-NF pcscf      @{ PCSCF_SIP_PORT = '5060'; PCSCF_ICSCF_URI = 'sip:127.0.0.1:5061;lr' }

Write-Host ""
Write-Host "IMS core is up. SIP entry: 127.0.0.1:5060/UDP (P-CSCF)."
Write-Host "Probes: hss :8081, icscf :8082, scscf :8083, pcscf :8084, bgcf :8085, mgcf :8086, enumdns :8087, statestore :8088"
Write-Host "Logs:   Receive-Job -Name scscf -Keep"
