import random
from app.models.schemas import EnrichedAlert, ThreatIndicator, SIEMAlert, CorrelationIncident
from app.services.ingestion import ingest_threat_data, ingest_siem_logs, ingest_incidents, store

def enrich_alerts() -> list[EnrichedAlert]:
    """
    Correlates SIEM logs with Threat Intelligence.
    Returns a list of EnrichedAlert objects.
    """
    threats = ingest_threat_data()
    logs = ingest_siem_logs()
    
    enriched_alerts = []
    
    threat_map = {t.value: t for t in threats}
    
    for log in logs:
        matched_indicators = []
        
        # Check Source IP
        if log.source_ip and log.source_ip in threat_map:
            matched_indicators.append(threat_map[log.source_ip])
            
        # Check Destination IP
        if log.destination_ip and log.destination_ip in threat_map:
            matched_indicators.append(threat_map[log.destination_ip])
            
        # Calculate risk score
        base_score = 0
        if log.severity == "Critical": base_score = 40
        elif log.severity == "High": base_score = 30
        elif log.severity == "Medium": base_score = 20
        else: base_score = 10
        
        mitre_tech = log.mitre_technique
        summary = f"Alert correlates with {len(matched_indicators)} known threat indicators."
        if log.mitre_technique:
            summary += f" [MITRE: {log.mitre_technique}]"
            
        # URL Analysis for Browser Forensics
        if log.url:
            lower_url = log.url.lower()
            suspicious_keywords = ["login", "signin", "bank", "account", "update", "verify", "secure"]
            if any(kw in lower_url for kw in suspicious_keywords):
                # Simplified check for non-standard domains
                safe_domains = ["google.com", "microsoft.com", "github.com", "stackoverflow.com", "localhost"]
                domain = lower_url.split('/')[2] if '//' in lower_url else lower_url
                is_safe = any(safe in domain for safe in safe_domains)
                
                if not is_safe:
                    base_score += 30
                    summary = f"Suspicious keyword in URL: {log.url}"
                    mitre_tech = "T1566.002" # Spearphishing Link

        threat_score = sum(t.risk_score for t in matched_indicators)
        total_risk = min(100, base_score + threat_score)
        
        # EnrichedAlert inherits from SIEMAlert. We must avoid passing duplicate arguments
        # for fields that exist in both log.dict() and explicit kwargs.
        enrichment = EnrichedAlert(
            **log.dict(exclude={'summary', 'mitre_technique', 'risk_score'}),
            matched_indicators=matched_indicators,
            risk_score=total_risk,
            mitre_technique=mitre_tech,
            summary=summary
        )
        enriched_alerts.append(enrichment)
            
    # Run correlation engine after enrichment
    correlate_incidents(enriched_alerts)
            
    return enriched_alerts

def correlate_incidents(alerts: list[EnrichedAlert]):
    """
    Simple correlation engine to detect multi-stage attacks.
    """
    # Group by source IP
    events_by_ip = {}
    for alert in alerts:
        if not alert.source_ip: continue
        if alert.source_ip not in events_by_ip:
            events_by_ip[alert.source_ip] = []
        events_by_ip[alert.source_ip].append(alert)
        
    for ip, events in events_by_ip.items():
        # Heuristic: Critical alert + multiple distinct MITRE techniques
        mitre_chain = set(e.mitre_technique for e in events if e.mitre_technique)
        critical_events = [e for e in events if e.severity == "Critical" or e.risk_score > 80]
        
        if len(mitre_chain) >= 2 and len(critical_events) > 0:
            # Create or update incident
            incident_id = f"inc-{ip.replace('.', '-')}"
            
            # Check if incident already exists (simplified check)
            existing = next((i for i in store.incidents if i.id == incident_id), None)
            
            if not existing:
                incident = CorrelationIncident(
                    id=incident_id,
                    title=f"Multi-Stage Attack from {ip}",
                    severity="Critical",
                    alerts=events[-5:], # Keep last 5 relevant events
                    mitre_chain=list(mitre_chain),
                    confidence=0.85 + (len(mitre_chain) * 0.05),
                    status="Open"
                )
                store.incidents.append(incident)

def get_incidents() -> list[CorrelationIncident]:
    return store.incidents

