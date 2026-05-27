#!/usr/bin/env python3
"""
check_vertiv_airflow.py - Icinga2/Nagios plugin for Vertiv/Geist WD100 environmental sensors
Targets: Vertiv BB-REL-THA4 / Geist WD100 environmental monitors
Supports SNMPv2c and SNMPv3
Author: Custom plugin for Icinga2/IcingaDirector
Version: 1.3

Metrics collected:
  - Front of Rack Temp  (internal sensor, col 5) → alerting: warn >80°F / crit >85°F
  - Rear of Rack Temp   (external sensor, col 5) → alerting: warn >84°F / crit >88°F
  - Backup A/C Air Flow (external sensor, col 6) → informational only
  - Humidity Monitor    (internal sensor, col 6) → informational only

All metrics always emit perfdata. Temperature thresholds are in °F.
Default thresholds can be overridden via --warn-front / --crit-front /
--warn-rear / --crit-rear.

SNMP OID structure (Geist WD100, enterprise OID 1.3.6.1.4.1.21239):
  Internal table : 1.3.6.1.4.1.21239.5.1.2.1
    col 3=name  col 4=avail  col 5=temp(×0.1°F)  col 6=humidity%  col 8=airflow

  External table : 1.3.6.1.4.1.21239.5.1.5.1
    col 3=name  col 4=avail  col 5=temp(×0.1°F)  col 6=airflow
"""

import argparse
import sys
import subprocess
import re

EXIT_OK       = 0
EXIT_WARNING  = 1
EXIT_CRITICAL = 2
EXIT_UNKNOWN  = 3

OID_INTERNAL = ".1.3.6.1.4.1.21239.5.1.2.1"   # Front of Rack / Humidity
OID_EXTERNAL = ".1.3.6.1.4.1.21239.5.1.5.1"   # Rear of Rack / Backup A/C

COL_NAME         = 3
COL_AVAIL        = 4
COL_TEMP         = 5   # tenths of °F  (e.g. 705 = 70.5°F)
COL_HUMIDITY     = 6   # % (internal table only)
COL_AIRFLOW_INT  = 8   # internal table
COL_AIRFLOW_EXT  = 6   # external table

# Default temperature thresholds (°F)
DEFAULT_WARN_FRONT = 80.0
DEFAULT_CRIT_FRONT = 85.0
DEFAULT_WARN_REAR  = 84.0
DEFAULT_CRIT_REAR  = 88.0


# ---------------------------------------------------------------------------
# SNMP helpers
# ---------------------------------------------------------------------------

def build_snmp_args(args):
    if args.snmp_version == "2c":
        return ["-v2c", "-c", args.community]
    elif args.snmp_version == "3":
        v3 = ["-v3", "-u", args.v3_user]
        if args.v3_level:
            v3 += ["-l", args.v3_level]
        if args.v3_auth_proto:
            v3 += ["-a", args.v3_auth_proto]
        if args.v3_auth:
            v3 += ["-A", args.v3_auth]
        if args.v3_priv_proto:
            v3 += ["-x", args.v3_priv_proto]
        if args.v3_priv:
            v3 += ["-X", args.v3_priv]
        return v3
    else:
        print(f"UNKNOWN - Unsupported SNMP version: {args.snmp_version}")
        sys.exit(EXIT_UNKNOWN)


def snmpwalk(args, oid):
    cmd = (
        ["snmpwalk", "-Oqn", "-t", str(args.timeout), "-r", "2"]
        + build_snmp_args(args)
        + [args.host, oid]
    )
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=args.timeout + 10
        )
        lines = []
        for line in result.stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                lines.append((parts[0], parts[1].strip().strip('"')))
        return lines
    except subprocess.TimeoutExpired:
        return []
    except FileNotFoundError:
