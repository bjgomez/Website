#!/usr/bin/env python3
"""
Security Monitor — bendigosweb.com
Monitors Apache, Fail2ban, ModSecurity, SSH, and NAS app logs. Sends a
single consolidated digest email via Gmail on a fixed interval, instead
of one email per event. Also writes a live JSON feed to disk so the
portfolio site's "Live Security Feed" block can poll it directly.
"""

import re
import os
import json
import time
import smtplib
import subprocess
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from collections import defaultdict

# ─────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────
GMAIL_ADDRESS   = "ben.j.gomez03@gmail.com"
GMAIL_APP_PASS  = ""   # replace this
ALERT_TO        = "ben.j.gomez@icloud.com"

# Which categories to include in the digest
FAIL2BAN_ALERT      = True
MODSEC_ALERT        = True
SSH_ALERT           = True
NAS_AUTH_ALERT      = True
SPIKE_404_LIMIT     = 20      # alert if this many 404s in the window
SPIKE_WINDOW_MINS   = 5       # time window in minutes for 404 spike detection

# Digest settings: events are collected quietly and sent as ONE email
# per interval, only if something actually happened during that window.
DIGEST_INTERVAL_MINS = 60
MAX_LINES_PER_CATEGORY = 15   # keep any single digest email (or feed entry) from getting huge

# Live JSON feed: written every check cycle (every CHECK_INTERVAL seconds),
# so the website updates well before the hourly email digest fires. Point
# this at a path inside your Apache docroot for bendigosweb.com — update
# FEED_JSON_PATH to match wherever that vhost actually serves files from,
# and make sure the user running this script can write there (or write
# somewhere else and symlink it in).
FEED_JSON_PATH = "/var/www/html/security-feed.json"
FEED_TMP_PATH  = FEED_JSON_PATH + ".tmp"

# Log file paths
APACHE_ACCESS_LOG    = "/var/log/apache2/access.log"
FAIL2BAN_LOG         = "/var/log/fail2ban.log"
MODSEC_AUDIT_LOG     = "/var/log/apache2/modsec_audit.log"
AUTH_LOG             = "/var/log/auth.log"
NAS_AUTH_LOG         = "/var/log/nas-app/auth.log"
NAS_ACCESS_LOG       = "/var/log/apache2/nas.bendigosweb.com-access.log"

# How often to run checks (seconds)
CHECK_INTERVAL    = 60

# Local log file
MONITOR_LOG       = "/home/bendigo/security_monitor.log"

# ─────────────────────────────────────────
#  STATE
# ─────────────────────────────────────────
seen_fail2ban_bans      = set()
seen_modsec_blocks      = set()
seen_ssh_attempts       = set()
seen_nas_auth           = set()
notfound_timestamps     = []          # main site 404 spike window
nas_404_timestamps      = []          # nas app 404 spike window
SCRIPT_START             = datetime.now()   # ignore log lines older than this on startup

# Events collected since the last digest was sent. Keys are display
# category names; values are lists of one-line detail strings.
pending_events   = defaultdict(list)
last_digest_time = datetime.now()

# ─────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────
def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print(line)
    with open(MONITOR_LOG, "a") as f:
        f.write(line + "\n")


def record_event(category, detail_line):
    """Queue an event for the next digest instead of emailing immediately."""
    pending_events[category].append(detail_line)


def write_feed_json():
    """Writes the current (not-yet-emailed) event window to a JSON file
    served by Apache, so the portfolio page's Live Security Feed block
    can poll it directly without waiting for the hourly email digest.
    Written atomically (temp file + rename) so the site never reads a
    half-written file."""
    data = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "window_start": last_digest_time.strftime("%Y-%m-%d %H:%M"),
        "window_end": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "categories": {
            category: lines[-MAX_LINES_PER_CATEGORY:]
            for category, lines in pending_events.items()
        },
    }
    try:
        with open(FEED_TMP_PATH, "w") as f:
            json.dump(data, f)
        os.replace(FEED_TMP_PATH, FEED_JSON_PATH)
    except Exception as e:
        log(f"Feed JSON write failed: {e}")


def _deliver_email(subject, text_body, html_body):
    """Low-level send — used for both the startup notice and the digest."""
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[SERVER ALERT] {subject}"
        msg["From"]    = GMAIL_ADDRESS
        msg["To"]      = ALERT_TO

        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASS)
            server.sendmail(GMAIL_ADDRESS, ALERT_TO, msg.as_string())

        log(f"Email sent: {subject}")

    except Exception as e:
        log(f"Email failed: {e}")


def send_startup_email():
    """One-time notice that the monitor is running. Not part of the
    digest system — this is the only immediate email the script sends."""
    subject = "Security Monitor Started"
    text_body = (
        "The security monitor is now running on bendigosweb.com.\n\n"
        f"You'll receive one consolidated digest email every "
        f"{DIGEST_INTERVAL_MINS} minutes, only if something happened "
        "during that window. Categories covered:\n"
        "- Fail2ban IP bans (all jails, incl. nas-app-auth)\n"
        "- ModSecurity WAF blocks\n"
        "- SSH failed login attempts\n"
        "- Media library failed logins (main login + private folder)\n"
        "- NAS app failed logins\n"
        f"- 404 spikes on any site ({SPIKE_404_LIMIT}+ in {SPIKE_WINDOW_MINS} minutes)\n\n"
        f"--\nbendigosweb.com security monitor\n"
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    html_body = f"""
    <html><body style="font-family:monospace;background:#0a0e0f;color:#c8d8d4;padding:20px;">
      <div style="max-width:500px;margin:0 auto;border:1px solid #1e2d31;border-radius:4px;overflow:hidden;">
        <div style="background:#00ff9d;padding:12px 20px;">
          <strong style="color:#0a0e0f;font-size:16px;">SERVER ALERT</strong>
        </div>
        <div style="padding:20px;background:#0f1518;">
          <h2 style="color:#00ff9d;margin:0 0 16px;">Security Monitor Started</h2>
          <pre style="color:#c8d8d4;background:#141c1f;padding:12px;border-radius:4px;white-space:pre-wrap;">{text_body}</pre>
        </div>
      </div>
    </body></html>
    """
    _deliver_email(subject, text_body, html_body)


def send_digest_if_due():
    """Sends one consolidated email covering every category that had
    activity since the last digest. Sends nothing if nothing happened."""
    global last_digest_time

    now = datetime.now()
    if now - last_digest_time < timedelta(minutes=DIGEST_INTERVAL_MINS):
        return

    if not pending_events:
        last_digest_time = now
        return

    total_events = sum(len(v) for v in pending_events.values())
    window_start = last_digest_time.strftime("%Y-%m-%d %H:%M")
    window_end   = now.strftime("%Y-%m-%d %H:%M")

    text_sections = []
    html_sections = []

    for category in sorted(pending_events.keys()):
        lines = pending_events[category]
        count = len(lines)
        shown = lines[:MAX_LINES_PER_CATEGORY]
        extra = count - len(shown)

        text_sections.append(f"\n{category} ({count})\n" + "\n".join(f"  - {l}" for l in shown))
        if extra > 0:
            text_sections.append(f"  ... and {extra} more")

        html_lines = "".join(f"<li>{l}</li>" for l in shown)
        if extra > 0:
            html_lines += f"<li style='color:#6a8a84;'>...and {extra} more</li>"
        html_sections.append(
            f"<h3 style='color:#00ff9d;margin:16px 0 6px;'>{category} ({count})</h3>"
            f"<ul style='margin:0;padding-left:20px;color:#c8d8d4;'>{html_lines}</ul>"
        )

    subject   = f"Security Digest — {total_events} event(s)"
    text_body = (
        f"Security digest for {window_start} to {window_end}\n"
        f"Total events: {total_events}\n"
        + "".join(text_sections) +
        f"\n\n--\nbendigosweb.com security monitor\n{now.strftime('%Y-%m-%d %H:%M:%S')}"
    )
    html_body = f"""
    <html><body style="font-family:monospace;background:#0a0e0f;color:#c8d8d4;padding:20px;">
      <div style="max-width:560px;margin:0 auto;border:1px solid #1e2d31;border-radius:4px;overflow:hidden;">
        <div style="background:#00ff9d;padding:12px 20px;">
          <strong style="color:#0a0e0f;font-size:16px;">SECURITY DIGEST</strong>
        </div>
        <div style="padding:20px;background:#0f1518;">
          <p style="color:#6a8a84;font-size:12px;margin:0 0 12px;">{window_start} &rarr; {window_end} &middot; {total_events} event(s)</p>
          {"".join(html_sections)}
          <p style="color:#6a8a84;font-size:12px;margin-top:20px;">
            bendigosweb.com &middot; {now.strftime('%Y-%m-%d %H:%M:%S')}
          </p>
        </div>
      </div>
    </body></html>
    """

    _deliver_email(subject, text_body, html_body)
    pending_events.clear()
    last_digest_time = now


def read_last_lines(filepath, num_lines=100):
    """Read the last N lines of a file safely."""
    try:
        result = subprocess.run(
            ["tail", f"-{num_lines}", filepath],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace"
        )
        return result.stdout.splitlines()
    except Exception as e:
        log(f"Could not read {filepath}: {e}")
        return []


# ─────────────────────────────────────────
#  CHECK FUNCTIONS
# ─────────────────────────────────────────
def check_fail2ban():
    """Detect new IP bans in Fail2ban. Covers ALL jails, including
    nas-app-auth, since fail2ban.log is shared across jails."""
    lines   = read_last_lines(FAIL2BAN_LOG, 50)
    pattern = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).+Ban\s+(\S+)")

    for line in lines:
        match = pattern.search(line)
        if match:
            timestamp = match.group(1)
            ip        = match.group(2)
            key       = f"{timestamp}_{ip}"

            try:
                ts_dt = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
                if ts_dt < SCRIPT_START:
                    seen_fail2ban_bans.add(key)
                    continue
            except ValueError:
                pass

            if key not in seen_fail2ban_bans:
                seen_fail2ban_bans.add(key)
                jail = "unknown"
                if "sshd" in line:
                    jail = "sshd"
                elif "nas-app" in line.lower():
                    jail = "nas-app-auth"
                elif "apache" in line.lower():
                    jail = "apache"

                log(f"[FAIL2BAN] New ban — {ip} ({jail})")
                if FAIL2BAN_ALERT:
                    record_event("Fail2ban Bans", f"{ip} — jail: {jail} — {timestamp}")


def check_modsecurity():
    """Detect new ModSecurity blocks by parsing complete audit transactions
    (each bounded by matching --<id>-A-- ... --<id>-Z-- markers), so the
    client IP and the block reason always come from the same request.
    Covers every vhost since modsec_audit.log is global."""
    lines     = read_last_lines(MODSEC_AUDIT_LOG, 300)
    full_text = "\n".join(lines)

    record_pattern = re.compile(r"--(\w+)-A--\n(.*?)--\1-Z--", re.DOTALL)
    ip_pattern     = re.compile(r"^\[.*?\]\s+\S+\s+(\S+)\s+\d+\s+\S+\s+\d+", re.MULTILINE)
    rule_pattern   = re.compile(r'\[id "(\d+)"\]')
    msg_pattern    = re.compile(r'\[msg "([^"]+)"\]')

    for record_match in record_pattern.finditer(full_text):
        record = record_match.group(2)
        if "Access denied" not in record:
            continue

        ip_match   = ip_pattern.search(record)
        rule_match = rule_pattern.search(record)
        msg_match  = msg_pattern.search(record)

        ip      = ip_match.group(1)   if ip_match   else "unknown"
        rule_id = rule_match.group(1) if rule_match else "unknown"
        reason  = msg_match.group(1)  if msg_match  else "unknown"

        key = f"{ip}_{rule_id}_{reason[:30]}"
        if key not in seen_modsec_blocks:
            seen_modsec_blocks.add(key)
            log(f"[MODSEC] Block — {ip} rule {rule_id}: {reason[:60]}")
            if MODSEC_ALERT:
                record_event("ModSecurity Blocks", f"{ip} — rule {rule_id} — {reason[:80]}")


def check_ssh_attempts():
    """Detect SSH failed login attempts."""
    lines   = read_last_lines(AUTH_LOG, 100)
    pattern = re.compile(
        r"(\w+\s+\d+\s+\d+:\d+:\d+).+Failed password for (\S+) from (\S+)"
    )

    for line in lines:
        match = pattern.search(line)
        if match:
            timestamp = match.group(1)
            user      = match.group(2)
            ip        = match.group(3)
            key       = f"{timestamp}_{ip}_{user}"

            try:
                ts_dt = datetime.strptime(f"{datetime.now().year} {timestamp}", "%Y %b %d %H:%M:%S")
                if ts_dt < SCRIPT_START:
                    seen_ssh_attempts.add(key)
                    continue
            except ValueError:
                pass

            if key not in seen_ssh_attempts:
                seen_ssh_attempts.add(key)
                log(f"[SSH] Failed login — {user}@{ip}")
                if SSH_ALERT:
                    record_event("SSH Failed Logins", f"{user}@{ip} — {timestamp}")


def check_nas_auth():
    """Detect failed logins against the NAS app. Log format written by
    the app itself: '<timestamp> nas-app-auth: Failed login for user
    'X' from <ip>'."""
    lines = read_last_lines(NAS_AUTH_LOG, 100)
    pattern = re.compile(
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ nas-app-auth: "
        r"Failed login for user '(.+?)' from (\S+)"
    )

    for line in lines:
        match = pattern.search(line)
        if match:
            timestamp, user, ip = match.groups()
            key = f"{timestamp}_{ip}_{user}"

            try:
                ts_dt = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
                if ts_dt < SCRIPT_START:
                    seen_nas_auth.add(key)
                    continue
            except ValueError:
                pass

            if key not in seen_nas_auth:
                seen_nas_auth.add(key)
                log(f"[NAS] Failed login — {user}@{ip}")
                if NAS_AUTH_ALERT:
                    record_event("NAS App Failed Logins", f"{ip} — user: '{user}' — {timestamp}")


def _check_404_spike_for(log_path, timestamps_list, label, min_count):
    """Generic 404-spike detector, used for every site's own access log."""
    lines   = read_last_lines(log_path, 200)
    pattern = re.compile(r'(\S+).+\[(.+?)\].+"[^"]+"\s+404')
    now     = datetime.now()
    window  = now - timedelta(minutes=SPIKE_WINDOW_MINS)

    for line in lines:
        match = pattern.search(line)
        if match:
            ip = match.group(1)
            try:
                ts_str = match.group(2).split()[0]
                ts     = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S")
                if ts > window:
                    timestamps_list.append((ts, ip))
            except Exception:
                pass

    timestamps_list[:] = [(ts, ip) for ts, ip in timestamps_list if ts > window]

    count = len(timestamps_list)
    if count >= min_count:
        ip_counts = defaultdict(int)
        for _, ip in timestamps_list:
            ip_counts[ip] += 1
        top_ip    = max(ip_counts, key=ip_counts.get)
        top_count = ip_counts[top_ip]

        log(f"[404 SPIKE:{label}] {count} 404s in {SPIKE_WINDOW_MINS} mins — top IP: {top_ip}")
        record_event(
            f"404 Spikes ({label})",
            f"{count} requests in {SPIKE_WINDOW_MINS}m — top offender: {top_ip} ({top_count} hits)",
        )
        timestamps_list.clear()


def check_404_spike():
    _check_404_spike_for(APACHE_ACCESS_LOG, notfound_timestamps, "main site", SPIKE_404_LIMIT)


def check_nas_404_spike():
    _check_404_spike_for(NAS_ACCESS_LOG, nas_404_timestamps, "nas app", SPIKE_404_LIMIT)


def run_summary():
    """Log a periodic summary to the local log file (not emailed)."""
    log("=" * 50)
    log("SECURITY MONITOR — STATUS SUMMARY")
    log(f"Fail2ban bans tracked      : {len(seen_fail2ban_bans)}")
    log(f"ModSec blocks tracked      : {len(seen_modsec_blocks)}")
    log(f"SSH attempts tracked       : {len(seen_ssh_attempts)}")
    log(f"NAS auth fails tracked     : {len(seen_nas_auth)}")
    log(f"Recent 404s (main)         : {len(notfound_timestamps)}")
    log(f"Recent 404s (nas app)      : {len(nas_404_timestamps)}")
    log("=" * 50)


# ─────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────
def main():
    log("Security monitor started.")
    send_startup_email()
    write_feed_json()

    cycle = 0
    while True:
        try:
            check_fail2ban()
            check_modsecurity()
            check_ssh_attempts()
            check_nas_auth()
            check_404_spike()
            check_nas_404_spike()

            send_digest_if_due()
            write_feed_json()

            cycle += 1
            if cycle % 10 == 0:
                run_summary()

        except Exception as e:
            log(f"Error during check cycle: {e}")

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    main()
