from app.models.schemas import EnrichedAlert

def generate_threat_summary(alerts: list[EnrichedAlert]) -> str:
    """
    Simulates LLM-based summarization of threat campaigns.
    """
    if not alerts:
        return "No significant threats detected."
        
    critical_alerts = [a for a in alerts if a.risk_score > 80]
    sources = set(a.source_ip for a in critical_alerts if a.source_ip)
    
    summary = f"""
    **Threat Intelligence Summary**
    
    Detected {len(alerts)} alerts correlated with known threat indicators.
    There are {len(critical_alerts)} CRITICAL alerts requiring immediate attention.
    
    **Top Active Threat Actors:**
    - {', '.join(set([m.source for a in alerts for m in a.matched_indicators][:3])) or "Unknown"}
    
    **Impacted Assets:**
    - {', '.join(set([a.destination_ip for a in alerts if a.destination_ip][:3]))}
    
    **AI Recommendation:**
    Isolate affected hosts immediately. Review firewall logs for traffic from {', '.join(list(sources)[:3])}.
    """
    return summary.strip()
