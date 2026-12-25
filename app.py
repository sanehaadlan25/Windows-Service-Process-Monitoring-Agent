import streamlit as st
import pandas as pd
import copy
from datetime import datetime

st.set_page_config(page_title="Windows Service & Process Monitoring Agent", page_icon="🛡️", layout="wide")

DEFAULT_PROCESSES = [
    {"PID": 4, "PPID": 0, "Parent": "System Idle", "Name": "System", "Path": "C:\\Windows\\System32\\ntoskrnl.exe", "User": "NT AUTHORITY\\SYSTEM", "Signed": True},
    {"PID": 612, "PPID": 4, "Parent": "System", "Name": "smss.exe", "Path": "C:\\Windows\\System32\\smss.exe", "User": "NT AUTHORITY\\SYSTEM", "Signed": True},
    {"PID": 840, "PPID": 612, "Parent": "wininit.exe", "Name": "services.exe", "Path": "C:\\Windows\\System32\\services.exe", "User": "NT AUTHORITY\\SYSTEM", "Signed": True},
    {"PID": 1024, "PPID": 840, "Parent": "services.exe", "Name": "svchost.exe", "Path": "C:\\Windows\\System32\\svchost.exe", "User": "NT AUTHORITY\\NETWORK SERVICE", "Signed": True},
    {"PID": 3410, "PPID": 2100, "Parent": "explorer.exe", "Name": "chrome.exe", "Path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "User": "CORP\\Employee01", "Signed": True},
    {"PID": 4120, "PPID": 2100, "Parent": "explorer.exe", "Name": "winword.exe", "Path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "User": "CORP\\Employee01", "Signed": True}
]

DEFAULT_SERVICES = [
    {"ServiceName": "WinDefend", "DisplayName": "Microsoft Defender Antivirus Service", "StartType": "Auto", "State": "Running", "Account": "LocalSystem", "BinaryPath": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe", "Signed": True},
    {"ServiceName": "EventLog", "DisplayName": "Windows Event Log", "StartType": "Auto", "State": "Running", "Account": "LocalService", "BinaryPath": "C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted", "Signed": True},
    {"ServiceName": "Spooler", "DisplayName": "Print Spooler", "StartType": "Auto", "State": "Running", "Account": "LocalSystem", "BinaryPath": "C:\\Windows\\System32\\spoolsv.exe", "Signed": True},
    {"ServiceName": "wuauserv", "DisplayName": "Windows Update", "StartType": "Manual", "State": "Stopped", "Account": "LocalSystem", "BinaryPath": "C:\\Windows\\System32\\svchost.exe -k netsvcs", "Signed": True}
]

WHITELIST_PATHS = ["c:\\windows\\system32\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\windows defender\\"]
SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrobat.exe", "w3wp.exe"}
SHELL_CHILDREN = {"powershell.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe"}

if "procs" not in st.session_state:
    st.session_state.procs = copy.deepcopy(DEFAULT_PROCESSES)
if "svcs" not in st.session_state:
    st.session_state.svcs = copy.deepcopy(DEFAULT_SERVICES)

def analyze_telemetry(procs, svcs):
    alerts = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for p in procs:
        parent, name, path = p["Parent"].lower(), p["Name"].lower(), p["Path"].lower()
        if parent in SUSPICIOUS_PARENTS and name in SHELL_CHILDREN:
            alerts.append({"Timestamp": now, "Severity": "CRITICAL", "Category": "Parent-Child Anomaly", "Target": f"{p['Parent']} -> {p['Name']} (PID: {p['PID']})", "Path": p["Path"], "MITRE": "T1059.001 - Command & Scripting Interpreter", "Reason": "Office/Web process spawned a command shell."})
        if any(d in path for d in ["\\temp\\", "\\appdata\\", "\\public\\", "\\users\\"]) and not p["Signed"]:
            alerts.append({"Timestamp": now, "Severity": "HIGH", "Category": "Unauthorized Process", "Target": f"{p['Name']} (PID: {p['PID']})", "Path": p["Path"], "MITRE": "T1204.002 - Malicious File Execution", "Reason": "Unsigned binary running from user-writable directory."})
        if name in {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe"} and not path.startswith("c:\\windows\\system32\\"):
            alerts.append({"Timestamp": now, "Severity": "CRITICAL", "Category": "Process Masquerading", "Target": f"{p['Name']} (PID: {p['PID']})", "Path": p["Path"], "MITRE": "T1036.005 - Match Legitimate Name/Location", "Reason": "Core Windows process name running outside System32."})

    for s in svcs:
        spath = s["BinaryPath"].lower()
        if not any(spath.startswith(w) for w in WHITELIST_PATHS) or not s["Signed"]:
            alerts.append({"Timestamp": now, "Severity": "CRITICAL", "Category": "Malicious Startup Service", "Target": f"{s['ServiceName']} ({s['Account']})", "Path": s["BinaryPath"], "MITRE": "T1543.003 - Create or Modify Windows Service", "Reason": "Unverified or unsigned service registered outside standard system directories."})

    return alerts

alerts = analyze_telemetry(st.session_state.procs, st.session_state.svcs)
posture = "HEALTHY (VERIFIED)" if not alerts else f"COMPROMISED ({len(alerts)} ALERTS)"

st.title("🛡️ Windows Service & Process Monitoring Agent")
st.caption("Enterprise EDR Process Lineage Analysis, Startup Service Auditing & Behavioral Anomaly Detection")

m1, m2, m3, m4 = st.columns(4)
m1.metric("Endpoint Security Posture", posture)
m2.metric("Active Monitored Processes", len(st.session_state.procs))
m3.metric("Audited Windows Services", len(st.session_state.svcs))
m4.metric("Active Behavioral Alerts", len(alerts))

t1, t2, t3, t4 = st.tabs(["1️⃣ Active Process Tree", "2️⃣ Startup Services Audit", "3️⃣ Threat Simulation Lab", "4️⃣ EDR Alerts & Report"])

with t1:
    st.subheader("Live Process Hierarchy & Whitelist Verification")
    st.dataframe(pd.DataFrame(st.session_state.procs), use_container_width=True, hide_index=True)

with t2:
    st.subheader("Windows Startup & Background Service Configuration Audit")
    st.dataframe(pd.DataFrame(st.session_state.svcs), use_container_width=True, hide_index=True)

with t3:
    st.subheader("Controlled Adversary Behavior & Persistence Simulation")
    c1, c2, c3, c4 = st.columns(4)
    if c1.button("⚠️ Macro Shell Spawn"):
        st.session_state.procs.append({"PID": 5892, "PPID": 4120, "Parent": "winword.exe", "Name": "powershell.exe", "Path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "User": "CORP\\Employee01", "Signed": True})
        st.rerun()
    if c2.button("🎭 Process Masquerading"):
        st.session_state.procs.append({"PID": 6104, "PPID": 2100, "Parent": "explorer.exe", "Name": "svchost.exe", "Path": "C:\\Users\\Employee01\\AppData\\Local\\Temp\\svchost.exe", "User": "CORP\\Employee01", "Signed": False})
        st.rerun()
    if c3.button("🛑 Rogue SYSTEM Service"):
        st.session_state.svcs.append({"ServiceName": "SysTelemetrySvc", "DisplayName": "Windows Core Telemetry Helper", "StartType": "Auto", "State": "Running", "Account": "LocalSystem", "BinaryPath": "C:\\ProgramData\\UpdateCache\\svc_host_agent.exe", "Signed": False})
        st.rerun()
    if c4.button("🧹 Restore Clean Endpoint"):
        st.session_state.procs = copy.deepcopy(DEFAULT_PROCESSES)
        st.session_state.svcs = copy.deepcopy(DEFAULT_SERVICES)
        st.rerun()

with t4:
    st.subheader("Real-Time EDR Detection Console & Consolidated Report")
    if not alerts:
        st.success("✅ Zero Anomalous Processes or Malicious Services Detected.")
    else:
        st.error(f"🚨 {len(alerts)} High-Risk Behavioral Anomaly(s) Detected!")
        st.dataframe(pd.DataFrame(alerts), use_container_width=True, hide_index=True)

    rep_lines = [
        "=== WINDOWS SERVICE & PROCESS MONITORING EDR REPORT ===",
        f"Generated At : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Posture      : {posture}",
        f"Total Alerts : {len(alerts)}\n"
    ]
    for idx, a in enumerate(alerts, 1):
        rep_lines.append(f"[{idx}] {a['Severity']} | {a['Category']} | {a['Target']} | Path: {a['Path']} | {a['MITRE']}")
    rep_lines.append("\nMITIGATIONS: Terminate rogue PIDs, disable unsigned SYSTEM services, enforce WDAC/AppLocker & Sysmon Event ID 1/6.")
    report_str = "\n".join(rep_lines)

    st.text_area("Consolidated EDR Audit Log:", report_str, height=240)
    st.download_button("📥 Download EDR Forensic Report (.txt)", report_str, "EDR_Process_Service_Report.txt")
