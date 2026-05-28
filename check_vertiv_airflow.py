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
        print("UNKNOWN - snmpwalk not found. Install net-snmp-utils.")
        sys.exit(EXIT_UNKNOWN)


def snmpwalk_indexed(args, oid):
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


def tenths_f_to_f(raw):
    """Convert raw tenths-of-°F to °F (e.g. 705 → 70.5)."""
    return round(raw / 10.0, 1)


def tenths_f_to_c(raw):
    """Convert raw tenths-of-°F to °C."""
    return round((raw / 10.0 - 32) * 5 / 9, 1)


def eval_threshold(value, warn, crit):
    """Return EXIT_CRITICAL, EXIT_WARNING, or EXIT_OK based on thresholds."""
    if value > crit:
        return EXIT_CRITICAL
    if value > warn:
        return EXIT_WARNING
    return EXIT_OK


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------

def get_internal(args):
    """
    Query internal sensor table.
    Returns list of dicts: name, avail, temp_raw, temp_f, temp_c, humidity.
    """
    names     = snmpwalk_indexed(args, f"{OID_INTERNAL}.{COL_NAME}")
    avails    = snmpwalk_indexed(args, f"{OID_INTERNAL}.{COL_AVAIL}")
    temps     = snmpwalk_indexed(args, f"{OID_INTERNAL}.{COL_TEMP}")
    humidities= snmpwalk_indexed(args, f"{OID_INTERNAL}.{COL_HUMIDITY}")

    sensors = []
    for idx, name in names.items():
        raw    = safe_int(temps.get(idx, 0))
        sensors.append({
            "name":     name,
            "avail":    safe_int(avails.get(idx, 0)),
            "temp_f":   tenths_f_to_f(raw),
            "temp_c":   tenths_f_to_c(raw),
            "humidity": safe_float(humidities.get(idx, 0)),
        })
    return sensors


def get_external(args):
    """
    Query external sensor table (BB-REL-THA4).
    Returns list of dicts: name, avail, temp_f, temp_c, airflow.
    """
    names    = snmpwalk_indexed(args, f"{OID_EXTERNAL}.{COL_NAME}")
    avails   = snmpwalk_indexed(args, f"{OID_EXTERNAL}.{COL_AVAIL}")
    temps    = snmpwalk_indexed(args, f"{OID_EXTERNAL}.{COL_TEMP}")
    airflows = snmpwalk_indexed(args, f"{OID_EXTERNAL}.{COL_AIRFLOW_EXT}")

    sensors = []
    for idx, name in names.items():
        raw = safe_int(temps.get(idx, 0))
        sensors.append({
            "name":    name,
            "avail":   safe_int(avails.get(idx, 0)),
            "temp_f":  tenths_f_to_f(raw),
            "temp_c":  tenths_f_to_c(raw),
            "airflow": safe_float(airflows.get(idx, 0)),
        })
    return sensors


# ---------------------------------------------------------------------------
# Main check
# ---------------------------------------------------------------------------

def run_check(args):
    """
    Single check function. Evaluates all metrics and returns worst state.

    Alerting metrics  : Front of Rack Temp, Rear of Rack Temp
    Informational only: Backup A/C Air Flow, Humidity Monitor
    """
    internal = get_internal(args)
    external = get_external(args)

    if not internal and not external:
        print(
            "UNKNOWN - No sensor data received via SNMP. "
            "Check connectivity and community string."
        )
        sys.exit(EXIT_UNKNOWN)

    overall_state = EXIT_OK
    status_parts  = []
    perfdata_parts= []
    problems      = []

    # ----------------------------------------------------------------
    # Internal sensor — Front of Rack Temp + Humidity (informational)
    # ----------------------------------------------------------------
    for s in internal:
        safe_name  = re.sub(r"[^a-zA-Z0-9_]", "_", s["name"]).strip("_")
        avail_str  = "OK" if s["avail"] else "N/A"

        # Front of Rack Temp — alerting
        state = eval_threshold(s["temp_f"], args.warn_front, args.crit_front)
        overall_state = max(overall_state, state)
        state_label = {EXIT_OK: "OK", EXIT_WARNING: "HIGH", EXIT_CRITICAL: "CRITICAL"}[state]

        if state != EXIT_OK:
            problems.append(
                f"Front of Rack Temp {s['temp_f']}°F [{state_label}] "
                f"(warn>{args.warn_front} crit>{args.crit_front})"
            )

        status_parts.append(
            f"Front Temp: {s['temp_f']}°F / {s['temp_c']}°C [{state_label}]"
        )
        perfdata_parts.append(
            f"front_temp_f__{safe_name}={s['temp_f']};{args.warn_front};{args.crit_front};0;120"
        )
        perfdata_parts.append(
            f"front_temp_c__{safe_name}={s['temp_c']};;;0;50"
        )

        # Humidity — informational only (no warn/crit in perfdata)
        status_parts.append(f"Humidity: {s['humidity']}% [{avail_str}]")
        perfdata_parts.append(f"humidity_pct__{safe_name}={s['humidity']};;;0;100")

    # ----------------------------------------------------------------
    # External sensor — Rear of Rack Temp (alerting) + Airflow (info)
    # ----------------------------------------------------------------
    for s in external:
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", s["name"]).strip("_")

        if s["avail"]:
            # Rear of Rack Temp — alerting
            state = eval_threshold(s["temp_f"], args.warn_rear, args.crit_rear)
            overall_state = max(overall_state, state)
            state_label = {EXIT_OK: "OK", EXIT_WARNING: "HIGH", EXIT_CRITICAL: "CRITICAL"}[state]

            if state != EXIT_OK:
                problems.append(
                    f"Rear of Rack Temp {s['temp_f']}°F [{state_label}] "
                    f"(warn>{args.warn_rear} crit>{args.crit_rear})"
                )

            status_parts.append(
                f"Rear Temp: {s['temp_f']}°F / {s['temp_c']}°C [{state_label}]"
            )
            perfdata_parts.append(
                f"rear_temp_f__{safe_name}={s['temp_f']};{args.warn_rear};{args.crit_rear};0;120"
            )
            perfdata_parts.append(
                f"rear_temp_c__{safe_name}={s['temp_c']};;;0;50"
            )

            # Backup A/C Air Flow — informational only
            status_parts.append(f"Backup A/C Airflow: {s['airflow']}")
            perfdata_parts.append(f"backup_ac_airflow__{safe_name}={s['airflow']};;;0;100")

        else:
            # Sensor not connected — emit U (unknown) in perfdata, N/A in status
            status_parts.append(
                f"Rear Temp: N/A (sensor not connected)"
            )
            status_parts.append(
                f"Backup A/C Airflow: N/A (sensor not connected)"
            )
            # 'U' is the standard Nagios/Icinga perfdata value for unavailable data.
            # Icinga will show a gap in graphs instead of a misleading 0.
            perfdata_parts.append(
                f"rear_temp_f__{safe_name}=U;{args.warn_rear};{args.crit_rear};0;120"
            )
            perfdata_parts.append(
                f"rear_temp_c__{safe_name}=U;;;0;50"
            )
            perfdata_parts.append(
                f"backup_ac_airflow__{safe_name}=U;;;0;100"
            )

    # ----------------------------------------------------------------
    # Output
    # ----------------------------------------------------------------
    perfdata = " ".join(perfdata_parts)
    detail   = " / ".join(status_parts)

    if overall_state == EXIT_CRITICAL:
        msg = "CRITICAL - " + " / ".join(problems) + f" / {detail} | {perfdata}"
        print(msg)
        sys.exit(EXIT_CRITICAL)

    if overall_state == EXIT_WARNING:
        msg = "WARNING - " + " / ".join(problems) + f" / {detail} | {perfdata}"
        print(msg)
        sys.exit(EXIT_WARNING)

    print(f"OK - {detail} | {perfdata}")
    sys.exit(EXIT_OK)


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "check_vertiv_airflow.py - Vertiv/Geist WD100 environmental monitor\n\n"
            "Alerting metrics:\n"
            f"  Front of Rack Temp : warn >{DEFAULT_WARN_FRONT}°F / crit >{DEFAULT_CRIT_FRONT}°F\n"
            f"  Rear of Rack Temp  : warn >{DEFAULT_WARN_REAR}°F / crit >{DEFAULT_CRIT_REAR}°F\n\n"
            "Informational only (perfdata, no alerts):\n"
            "  Backup A/C Air Flow\n"
            "  Humidity Monitor"
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument("-H", "--host", required=True, help="Device hostname or IP")
    parser.add_argument("--timeout", type=int, default=10,
                        help="SNMP timeout in seconds (default: 10)")

    thresholds = parser.add_argument_group("Temperature thresholds (°F)")
    thresholds.add_argument("--warn-front", type=float, default=DEFAULT_WARN_FRONT,
                            dest="warn_front",
                            help=f"Front of Rack warning threshold °F (default: {DEFAULT_WARN_FRONT})")
    thresholds.add_argument("--crit-front", type=float, default=DEFAULT_CRIT_FRONT,
                            dest="crit_front",
                            help=f"Front of Rack critical threshold °F (default: {DEFAULT_CRIT_FRONT})")
    thresholds.add_argument("--warn-rear",  type=float, default=DEFAULT_WARN_REAR,
                            dest="warn_rear",
                            help=f"Rear of Rack warning threshold °F (default: {DEFAULT_WARN_REAR})")
    thresholds.add_argument("--crit-rear",  type=float, default=DEFAULT_CRIT_REAR,
                            dest="crit_rear",
                            help=f"Rear of Rack critical threshold °F (default: {DEFAULT_CRIT_REAR})")

    snmp2 = parser.add_argument_group("SNMPv2c options")
    snmp2.add_argument("-C", "--community", default="public",
                       help="SNMP community string (default: public)")

    snmp3 = parser.add_argument_group("SNMPv3 options")
    snmp3.add_argument("--snmp-version", dest="snmp_version", default="2c",
                       choices=["2c", "3"], help="SNMP version (default: 2c)")
    snmp3.add_argument("--v3-user",       help="SNMPv3 username")
    snmp3.add_argument("--v3-level",      help="SNMPv3 security level")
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

if __name__ == "__main__":
    run_check(parse_args())
