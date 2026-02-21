from fastapi import APIRouter
from app.services.enrichment import enrich_alerts, get_incidents
from app.services.llm import generate_threat_summary
from app.models.schemas import EnrichedAlert, ThreatReport
from app.services.ingestion import store

router = APIRouter()

@router.get("/threats", response_model=ThreatReport)
def get_threat_intelligence():
    alerts = enrich_alerts()
    incidents = get_incidents()
    summary = generate_threat_summary(alerts)
    
    high_risk_count = sum(1 for a in alerts if a.risk_score > 70)
    
    return ThreatReport(
        alerts=alerts,
        incidents=incidents,
        total_alerts=len(alerts),
        high_risk_count=high_risk_count,
        summary=summary
    )

@router.get("/graph")
def get_attack_graph():
    """
    Build a REAL DATA attack graph from live system connections.
    
    Topology:
      - YOUR SYSTEM hub
      - Process nodes (chrome.exe, msedge.exe, svchost.exe, etc.)
      - Remote IPs / URLs they connect to
    
    Positions are computed by dagre on the frontend for clean auto-layout.
    """
    logs = store.logs[:100]
    
    node_map = {}
    edges = []
    edge_set = set()
    
    # Collect unique processes and their remote targets
    process_targets: dict = {}
    
    for log in logs:
        proc = log.process_name or "Unknown"
        dst = log.destination_ip or "0.0.0.0"
        event_type = log.event_type
        status = log.status or ""
        
        if proc not in process_targets:
            process_targets[proc] = set()
        
        dst_key = dst[:50]
        process_targets[proc].add((dst_key, event_type, status))
    
    # ── Hub node ──
    node_map["hub"] = {
        "id": "hub",
        "type": "custom",
        "data": {
            "label": "YOUR SYSTEM",
            "nodeType": "hub",
            "category": "hub"
        },
        "position": {"x": 0, "y": 0}
    }
    
    # ── Process nodes ──
    for proc in sorted(process_targets.keys()):
        proc_lower = proc.lower()
        if any(b in proc_lower for b in ("chrome", "edge", "firefox", "brave", "opera")):
            category = "internal"
        elif any(s in proc_lower for s in ("svchost", "system", "lsass", "services")):
            category = "hub"
        else:
            category = "target"
        
        node_map[f"proc-{proc}"] = {
            "id": f"proc-{proc}",
            "type": "custom",
            "data": {
                "label": proc,
                "nodeType": "source",
                "category": category,
            },
            "position": {"x": 0, "y": 0}
        }
        
        e_id = f"e-hub-{proc}"
        if e_id not in edge_set:
            edge_set.add(e_id)
            edges.append({
                "id": e_id,
                "source": "hub",
                "target": f"proc-{proc}",
                "animated": False,
                "style": {"stroke": "#00f3ff", "strokeWidth": 2}
            })
    
    # ── Remote target nodes ──
    all_targets = set()
    for targets in process_targets.values():
        for dst, evt, st in targets:
            all_targets.add(dst)
    
    for dst in sorted(all_targets)[:40]:
        is_internal = dst.startswith("127.") or dst.startswith("0.") or dst.startswith("10.") or dst.startswith("192.168.") or dst == "Localhost"
        is_browser_url = dst.startswith("http")
        
        if is_browser_url:
            category = "target"
        elif is_internal:
            category = "internal"
        else:
            category = "attacker"
        
        label = dst if len(dst) <= 30 else dst[:27] + "..."
        
        node_map[f"dst-{dst}"] = {
            "id": f"dst-{dst}",
            "type": "custom",
            "data": {
                "label": label,
                "nodeType": "destination",
                "category": category,
            },
            "position": {"x": 0, "y": 0}
        }
    
    # ── Edges: Process -> Target ──
    sorted_targets = sorted(all_targets)[:40]
    target_set = set(sorted_targets)
    
    for proc, targets in process_targets.items():
        for dst, evt, st in list(targets)[:10]:
            if dst not in target_set:
                continue
            
            e_id = f"e-{proc}-{dst}"
            if e_id in edge_set:
                continue
            edge_set.add(e_id)
            
            is_critical = st in ("ESTABLISHED", "SYN_SENT") and not (
                dst.startswith("127.") or dst.startswith("0.") or dst.startswith("192.168.")
            )
            is_browser = evt == "Browser Navigation"
            
            if is_critical:
                color, animated, width = "#ff0055", True, 3
            elif is_browser:
                color, animated, width = "#fcee0a", False, 2
            else:
                color, animated, width = "#00ff9d", False, 1
            
            edges.append({
                "id": e_id,
                "source": f"proc-{proc}",
                "target": f"dst-{dst}",
                "animated": animated,
                "label": st if st and st != "NONE" else "",
                "style": {"stroke": color, "strokeWidth": width},
                "labelStyle": {"fill": "#94a3b8", "fontSize": 9}
            })
        
    return {"nodes": list(node_map.values()), "edges": edges}


@router.post("/response/block-ip/{ip}")
def block_ip(ip: str):
    """
    Simulates a SOAR action to block an IP address on the firewall.
    """
    # Logic to call Firewall API would go here
    return {"status": "success", "message": f"Soar Action Triggered: IP {ip} has been blocked on the perimeter firewall.", "action": "block_ip", "target": ip}


@router.post("/simulate-attack")
def simulate_attack():
    """
    Injects a simulated multi-stage attack into the SIEM data store.
    This creates realistic alerts that appear on the dashboard in real-time.
    """
    import random
    from datetime import datetime
    from app.models.schemas import SIEMAlert
    
    attack_scenarios = [
        {
            "source_ip": f"185.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
            "destination_ip": "10.0.0.5",
            "event_type": "Brute Force Login",
            "severity": "Critical",
            "mitre_technique": "T1110",
            "process_name": "sshd",
            "status": "FAILED_AUTH",
            "raw_log": "Multiple failed SSH login attempts detected from external IP"
        },
        {
            "source_ip": f"91.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
            "destination_ip": "10.0.0.12",
            "event_type": "C2 Beacon",
            "severity": "Critical",
            "mitre_technique": "T1071",
            "process_name": "svchost.exe",
            "status": "ESTABLISHED",
            "raw_log": "Periodic outbound connection to known C2 infrastructure detected"
        },
        {
            "source_ip": "10.0.0.12",
            "destination_ip": f"45.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
            "event_type": "Data Exfiltration",
            "severity": "Critical",
            "mitre_technique": "T1048",
            "process_name": "curl.exe",
            "status": "ESTABLISHED",
            "raw_log": "Large outbound data transfer to unknown external endpoint"
        },
        {
            "source_ip": f"203.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
            "destination_ip": "10.0.0.8",
            "event_type": "Port Scan",
            "severity": "High",
            "mitre_technique": "T1046",
            "process_name": "nmap",
            "status": "SYN_SENT",
            "raw_log": "Sequential port scanning detected from external reconnaissance"
        },
        {
            "source_ip": "Localhost",
            "destination_ip": "http://secure-update-login.xyz/verify",
            "event_type": "Browser Navigation",
            "severity": "High",
            "mitre_technique": "T1566.002",
            "process_name": "Edge",
            "status": "HISTORY",
            "url": "http://secure-update-login.xyz/verify",
            "title": "Account Verification Required",
            "raw_log": "Suspicious phishing URL accessed via browser"
        }
    ]
    
    injected = []
    for scenario in attack_scenarios:
        ts = datetime.now()
        alert_id = f"sim-{int(ts.timestamp())}-{random.randint(1000,9999)}"
        
        alert = SIEMAlert(
            id=alert_id,
            timestamp=ts,
            source_ip=scenario["source_ip"],
            destination_ip=scenario["destination_ip"],
            event_type=scenario["event_type"],
            severity=scenario["severity"],
            mitre_technique=scenario.get("mitre_technique"),
            process_name=scenario.get("process_name"),
            pid=random.randint(1000, 65000),
            status=scenario.get("status"),
            url=scenario.get("url"),
            title=scenario.get("title"),
            raw_log=scenario["raw_log"]
        )
        
        store.logs.insert(0, alert)
        injected.append(alert_id)
    
    return {
        "status": "success",
        "message": f"Simulated {len(injected)} attack events injected",
        "alerts_injected": len(injected),
        "scenarios": [s["event_type"] for s in attack_scenarios]
    }

