#!/usr/bin/env bash
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# Boot the whole IMS core as local processes (Linux/macOS).
# Ctrl-C stops everything (trap kills the process group).
set -euo pipefail
cd "$(dirname "$0")/.."

make build

export IMS_HOME_DOMAIN=ims.local
export STATE_ENDPOINT=http://127.0.0.1:7000
export IMS_DNS_SERVER=127.0.0.1:5399
export IMS_ENUM_ZONE=e164.arpa

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM

run() { echo "starting $1"; "bin/$1" & pids+=($!); }

STATESTORE_ADDR=:7000                          run statestore
HSS_CX_ADDR=:3868 \
  HSS_PROVISION_FILE=deploy/provision.sample.json run hss
ENUMDNS_ADDR=127.0.0.1:5399 \
  ENUM_ZONE_FILE=deploy/enum-zone.sample.json     run enumdns
MGCF_SIP_PORT=5065                                run mgcf
BGCF_SIP_PORT=5064 BGCF_ROUTES='*=sip:127.0.0.1:5065' run bgcf
SCSCF_SIP_PORT=5062 SCSCF_HSS_ADDR=127.0.0.1:3868 \
  SCSCF_ICSCF_URI='sip:127.0.0.1:5061;lr' \
  SCSCF_BGCF_URI='sip:127.0.0.1:5064;lr'          run scscf
ICSCF_SIP_PORT=5061 ICSCF_HSS_ADDR=127.0.0.1:3868 \
  ICSCF_SCSCF_SET='sip:127.0.0.1:5062'            run icscf
PCSCF_SIP_PORT=5060 \
  PCSCF_ICSCF_URI='sip:127.0.0.1:5061;lr'         run pcscf

echo
echo "IMS core is up. SIP entry: 127.0.0.1:5060/UDP (P-CSCF). Ctrl-C stops."
wait
