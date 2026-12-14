import re


def parse_log_line(line):
    line = line.strip()

    if not line:
        return None

    # Format 1:
    # 2026-08-07 09:10:25 192.168.1.10 admin LOGIN_SUCCESS

    pattern1 = (
        r"^(\d{4}-\d{2}-\d{2})\s+"
        r"(\d{2}:\d{2}:\d{2})\s+"
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"(\S+)\s+"
        r"(LOGIN_SUCCESS|LOGIN_FAILED)$"
    )

    match = re.match(pattern1, line)

    if match:
        return match.groups()

    # Format 2:
    # 2026-08-08 10:15:20 - 192.168.1.10 - admin - LOGIN_SUCCESS

    pattern2 = (
        r"^(\d{4}-\d{2}-\d{2})\s+"
        r"(\d{2}:\d{2}:\d{2})\s*-\s*"
        r"(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*"
        r"(\S+)\s*-\s*"
        r"(LOGIN_SUCCESS|LOGIN_FAILED)$"
    )

    match = re.match(pattern2, line)

    if match:
        return match.groups()

    return None


def analyze_log(content):

    lines = content.splitlines()

    total_logins = 0
    successful_logins = 0
    failed_logins = 0

    failed_ip = {}
    suspicious_logins = []

    valid_lines = 0
    invalid_lines = 0

    # --------------------------------
    # LOG ANALYSIS
    # --------------------------------

    for line in lines:

        parsed = parse_log_line(line)

        if parsed is None:

            if line.strip():
                invalid_lines += 1

            continue

        date, time, ip, user, status = parsed

        valid_lines += 1
        total_logins += 1

        try:
            hour = int(time.split(":")[0])

        except (ValueError, IndexError):
            invalid_lines += 1
            continue

        # Successful login

        if status == "LOGIN_SUCCESS":

            successful_logins += 1

            # Login before 5 AM
            if hour < 5:

                suspicious_logins.append({
                    "user": user,
                    "time": time,
                    "ip": ip
                })

        # Failed login

        elif status == "LOGIN_FAILED":

            failed_logins += 1

            if ip in failed_ip:
                failed_ip[ip] += 1
            else:
                failed_ip[ip] = 1

    # --------------------------------
    # IP THREAT ANALYSIS
    # --------------------------------

    ip_threats = []

    high_threat_ips = 0
    medium_threat_ips = 0
    low_threat_ips = 0

    for ip, count in failed_ip.items():

        if count >= 5:

            threat_level = "HIGH"
            high_threat_ips += 1

        elif count >= 3:

            threat_level = "MEDIUM"
            medium_threat_ips += 1

        else:

            threat_level = "LOW"
            low_threat_ips += 1

        ip_threats.append({
            "ip": ip,
            "attempts": count,
            "threat": threat_level
        })

    # --------------------------------
    # BRUTE FORCE DETECTION
    # --------------------------------

    brute_force = []

    for ip, count in failed_ip.items():

        if count >= 5:

            brute_force.append({
                "ip": ip,
                "attempts": count
            })

    # --------------------------------
    # OVERALL RISK
    # --------------------------------

    if brute_force or suspicious_logins:

        risk = "HIGH"

    elif failed_logins >= 3:

        risk = "MEDIUM"

    else:

        risk = "LOW"

    # --------------------------------
    # THREAT SUMMARY
    # --------------------------------

    threat_summary = {

        "high": high_threat_ips,
        "medium": medium_threat_ips,
        "low": low_threat_ips,
        "brute_force": len(brute_force),
        "suspicious_logins": len(suspicious_logins),
        "invalid_logs": invalid_lines

    }

    # --------------------------------
    # SECURITY RECOMMENDATIONS
    # --------------------------------

    recommendations = []

    # Brute force recommendation

    if brute_force:

        recommendations.append({
            "icon": "🚨",
            "title": "Brute Force Protection",
            "message": (
                "Repeated failed login attempts were detected. "
                "Consider enabling account lockout, rate limiting, "
                "and monitoring the affected IP addresses."
            ),
            "level": "HIGH"
        })

    # Suspicious login recommendation

    if suspicious_logins:

        recommendations.append({
            "icon": "⚠️",
            "title": "Review Suspicious Login Activity",
            "message": (
                "Login activity was detected during an unusual time. "
                "Review the affected user's recent activity and "
                "verify whether the login was legitimate."
            ),
            "level": "HIGH"
        })

    # Multiple failed login recommendation

    if failed_logins >= 3 and not brute_force:

        recommendations.append({
            "icon": "🟡",
            "title": "Monitor Failed Login Attempts",
            "message": (
                "Multiple failed login attempts were detected. "
                "Monitor the source IP addresses for repeated activity "
                "and consider implementing login rate limiting."
            ),
            "level": "MEDIUM"
        })

    # Invalid log recommendation

    if invalid_lines > 0:

        recommendations.append({
            "icon": "📋",
            "title": "Check Log Quality",
            "message": (
                "Some log entries could not be processed. "
                "Check the log source and format to ensure that "
                "security events are recorded consistently."
            ),
            "level": "MEDIUM"
        })

    # No major threats

    if not recommendations:

        recommendations.append({
            "icon": "✅",
            "title": "No Immediate Action Required",
            "message": (
                "No major suspicious activity was detected in the "
                "analyzed log file. Continue regular security monitoring."
            ),
            "level": "LOW"
        })

    # --------------------------------
    # FINAL RESULT
    # --------------------------------

    return {

        "total_logins": total_logins,

        "successful_logins": successful_logins,

        "failed_logins": failed_logins,

        "failed_ip": failed_ip,

        "ip_threats": ip_threats,

        "brute_force": brute_force,

        "suspicious_logins": suspicious_logins,

        "valid_lines": valid_lines,

        "invalid_lines": invalid_lines,

        "risk": risk,

        "threat_summary": threat_summary,

        "recommendations": recommendations

    }