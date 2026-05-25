#!/usr/bin/env python3
"""
check_vertiv_airflow.py - Icinga2/Nagios plugin for Vertiv/Geist Watchdog airflow sensors
Targets: Vertiv BB-REL-THA4 / Geist WD100 and compatible Geist Watchdog environmental monitors
Supports SNMPv2c and SNMPv3
Author: Custom plugin for Icinga2/IcingaDirector
Version: 1.1

Modes:
  --type info   : Always returns OK (informational only, no alerts).
                  Collects perfdata for all discovered airflow sensors.
  --type status : Returns OK/WARNING/CRITICAL based on sensor availability.
                  Alerts ONLY if the sensor becomes unavailable/unreachable.

This plugin is intentionally designed to NEVER alert on airflow values.
It provides perfdata for dashboards and trending only.

Geist/Vertiv SNMP MIB OIDs used:
  Primary (Geist WD100 / BB-REL-THA4, enterprise OID 21239):
    1.3.6.1.4.1.21239.5.1.2.1.3.N  - climateName   (sensor label)
    1.3.6.1.4.1.21239.5.1.2.1.4.N  - climateAvail  (1=available, 0=unavailable)
    1.3.6.1.4.1.21239.5.1.2.1.8.N  - climateAirflow (airflow reading)

  Fallback (Geist V4 firmware, enterprise OID 17373):
    1.3.6.1.4.1.17373.4.3.1.1.3.N  - climateName
    1.3.6.1.4.1.17373.4.3.1.1.4.N  - climateAvail
    1.3.6.1.4.1.17373.4.3.1.1.8.N  - climateAirflow

  Fallback (Geist V3 / older firmware):
    1.3.6.1.4.1.17373.3.1.1.3.N    - climateName
    1.3.6.1.4.1.17373.3.1.1.4.N    - climateAvail
    1.3.6.1.4.1.17373.3.1.1.8.N    - climateAirflow

  The plugin auto-detects the correct OID tree (WD100 first, then V4, then V3).
  Use --oid-base to override if needed (e.g. for non-standard firmware).
"""

import argparse
import sys
import subprocess
import re

EXIT_OK       = 0
EXIT_WARNING  = 1
EXIT_CRITICAL = 2
EXIT_UNKNOWN  = 3

# Geist WD100 / BB-REL-THA4 (enterprise OID 21239) — confirmed working
OID_WD100_BASE = ".1.3.6.1.4.1.21239.5.1.2.1"
# Geist V4 firmware OID base (enterprise OID 17373)
OID_V4_BASE = ".1.3.6.1.4.1.17373.4.3.1.1"
# Geist V3 / older firmware OID base
OID_V3_BASE = ".1.3.6.1.4.1.17373.3.1.1"

# Column offsets within the climate table entry
COL_NAME     = 3
COL_AVAIL    = 4
COL_AIRFLOW  = 8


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
    """Run snmpwalk and return list of (full_oid, value) tuples."""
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
        print("UNKNOWN - snmpwalk not found. Install net-snmp-utils.")
        sys.exit(EXIT_UNKNOWN)


def snmpwalk_indexed(args, oid):
    """Return dict of {last_index: value} from snmpwalk."""
    result = {}
    for full_oid, value in snmpwalk(args, oid):
        idx = full_oid.rsplit(".", 1)[-1]
        result[idx] = value
    return result


def safe_float(val, default=0.0):
    try:
        return float(val)
    except (ValueError, TypeError):
        return default


def safe_int(val, default=0):
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


# ---------------------------------------------------------------------------
# Sensor discovery
# ---------------------------------------------------------------------------

def detect_oid_base(args):
    """
    Auto-detect the correct climate table OID base.
    Tries V4 first (newer firmware), falls back to V3 (older firmware).
    Returns the base OID string, or None if neither responds.
    """
    if args.oid_base:
        return args.oid_base

    for base in (OID_WD100_BASE, OID_V4_BASE, OID_V3_BASE):
        result = snmpwalk_indexed(args, f"{base}.{COL_NAME}")
        if result:
            return base
    return None


def get_airflow_sensors(args, base):
    """
    Walk the climate table and return a list of dicts for airflow sensors.
    Each dict has: index, name, avail, airflow_pct.

    If --sensor-name is set, only sensors whose name contains the filter
    string (case-insensitive) are returned.
    """
    names    = snmpwalk_indexed(args, f"{base}.{COL_NAME}")
    avails   = snmpwalk_indexed(args, f"{base}.{COL_AVAIL}")
    airflows = snmpwalk_indexed(args, f"{base}.{COL_AIRFLOW}")

    sensors = []
    name_filter = args.sensor_name.lower() if args.sensor_name else None

    for idx, name in names.items():
        # Apply name filter
        if name_filter and name_filter not in name.lower():
            continue

        avail       = safe_int(avails.get(idx, 1))
        airflow_pct = safe_float(airflows.get(idx, 0))

        sensors.append({
            "index":       idx,
            "name":        name,
            "avail":       avail,   # 1 = available, 0 = unavailable
            "airflow_pct": airflow_pct,
        })

    return sensors


# ---------------------------------------------------------------------------
# Check modes
# ---------------------------------------------------------------------------

def check_info(args, base):
    """
    Always returns OK. Collects airflow perfdata, never alerts on values.
    Returns UNKNOWN only if SNMP yields no data at all.
    """
    sensors = get_airflow_sensors(args, base)

    if not sensors:
        filter_msg = f" matching '{args.sensor_name}'" if args.sensor_name else ""
        print(
            f"UNKNOWN - No airflow sensors found{filter_msg}. "
            f"Check connectivity or use --sensor-name to adjust the filter."
        )
        sys.exit(EXIT_UNKNOWN)

    perfdata_parts = []
    status_parts   = []

    for s in sensors:
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", s["name"]).strip("_")
        avail_str = "OK" if s["avail"] else "UNAVAILABLE"

        perfdata_parts.append(
            f"'airflow_pct__{safe_name}'={s['airflow_pct']}%;;;0;100"
        )
        status_parts.append(
            f"{s['name']}: {s['airflow_pct']}% [{avail_str}]"
        )

    perfdata = " ".join(perfdata_parts)
    status   = " / ".join(status_parts)
    print(f"OK - Airflow: {status} | {perfdata}")
    sys.exit(EXIT_OK)


def check_status(args, base):
    """
    Returns CRITICAL if any matched sensor reports unavailable (avail=0).
    Returns WARNING  if fewer sensors are found than expected (--min-sensors).
    Returns OK otherwise.
    Never alerts on airflow percentage values.
    """
    sensors = get_airflow_sensors(args, base)

    if not sensors:
        filter_msg = f" matching '{args.sensor_name}'" if args.sensor_name else ""
        print(
            f"UNKNOWN - No airflow sensors found{filter_msg}. "
            f"Check connectivity or use --sensor-name to adjust the filter."
        )
        sys.exit(EXIT_UNKNOWN)

    perfdata_parts = []
    unavailable    = []

    for s in sensors:
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", s["name"]).strip("_")
        perfdata_parts.append(
            f"'airflow_pct__{safe_name}'={s['airflow_pct']}%;;;0;100"
        )
        if not s["avail"]:
            unavailable.append(s["name"])

    perfdata = " ".join(perfdata_parts)

    # Check minimum sensor count
    if args.min_sensors and len(sensors) < args.min_sensors:
        print(
            f"WARNING - Only {len(sensors)} airflow sensor(s) found "
            f"(expected at least {args.min_sensors}) | {perfdata}"
        )
        sys.exit(EXIT_WARNING)

    if unavailable:
        names = ", ".join(unavailable)
        print(f"CRITICAL - Airflow sensor(s) UNAVAILABLE: {names} | {perfdata}")
        sys.exit(EXIT_CRITICAL)

    summary = " / ".join(
        f"{s['name']}: {s['airflow_pct']}%" for s in sensors
    )
    print(f"OK - All airflow sensors available. {summary} | {perfdata}")
    sys.exit(EXIT_OK)


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "check_vertiv_airflow.py - Vertiv/Geist Watchdog airflow sensor monitor\n"
            "Designed for Vertiv BB-REL-THA4 and compatible Geist Watchdog devices.\n\n"
            "This plugin NEVER alerts on airflow values. Use --type info for pure\n"
            "perfdata collection, or --type status to alert on sensor availability only."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "-H", "--host", required=True,
        help="Device hostname or IP address"
    )
    parser.add_argument(
        "-t", "--type", required=True, choices=["info", "status"],
        help=(
            "Check type:\n"
            "  info   = informational only, always OK, full perfdata\n"
            "  status = alert only if sensor becomes unavailable (never on values)"
        ),
    )
    parser.add_argument(
        "--sensor-name",
        help=(
            "Filter sensors by name substring (case-insensitive).\n"
            "Default: collect all sensors in the climate table.\n"
            "Example: --sensor-name 'Backup AC' or --sensor-name 'airflow'"
        ),
    )
    parser.add_argument(
        "--min-sensors", type=int, dest="min_sensors",
        help="(status mode) Warn if fewer than N sensors are found"
    )
    parser.add_argument(
        "--oid-base",
        help=(
            "Override the climate table entry OID base.\n"
            f"Default: auto-detect (tries WD100={OID_WD100_BASE}, V4={OID_V4_BASE}, V3={OID_V3_BASE})"
        ),
    )
    parser.add_argument(
        "--timeout", type=int, default=10,
        help="SNMP timeout in seconds (default: 10)"
    )

    snmp2 = parser.add_argument_group("SNMPv2c options")
    snmp2.add_argument(
        "-C", "--community", default="public",
        help="SNMP community string (default: public)"
    )

    snmp3 = parser.add_argument_group("SNMPv3 options")
    snmp3.add_argument(
        "--snmp-version", dest="snmp_version", default="2c", choices=["2c", "3"],
        help="SNMP version (default: 2c)"
    )
    snmp3.add_argument("--v3-user",       help="SNMPv3 username")
    snmp3.add_argument("--v3-level",      help="SNMPv3 security level (noAuthNoPriv|authNoPriv|authPriv)")
    snmp3.add_argument("--v3-auth-proto", help="SNMPv3 auth protocol (MD5|SHA)")
    snmp3.add_argument("--v3-auth",       help="SNMPv3 auth password")
    snmp3.add_argument("--v3-priv-proto", help="SNMPv3 priv protocol (DES|AES)")
    snmp3.add_argument("--v3-priv",       help="SNMPv3 priv password")

    args = parser.parse_args()

    if args.snmp_version == "3" and not args.v3_user:
        parser.error("--v3-user is required when using SNMPv3")

    return args


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    args = parse_args()

    base = detect_oid_base(args)
    if base is None:
        print(
            "UNKNOWN - No Geist/Vertiv climate table found via SNMP. "
            "Check connectivity, community string, and that SNMP is enabled on the device."
        )
        sys.exit(EXIT_UNKNOWN)

    if args.type == "info":
        check_info(args, base)
    elif args.type == "status":
        check_status(args, base)


if __name__ == "__main__":
    main()
