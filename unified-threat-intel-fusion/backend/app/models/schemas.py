from pydantic import BaseModel
from typing import List, Optional, Any
from datetime import datetime

class ThreatIndicator(BaseModel):
    id: str
    type: str  # e.g., "ip-addr", "domain", "url"
    value: str
    description: Optional[str] = None
    source: str
    timestamp: datetime
    risk_score: int
    mitre_technique: Optional[str] = None # e.g., "T1566"

class SIEMAlert(BaseModel):
    id: str
    timestamp: datetime
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    event_type: str
    severity: str
    raw_log: str
    mitre_technique: Optional[str] = None # e.g., "T1110"
    process_name: Optional[str] = None # e.g. "chrome.exe"
    pid: Optional[int] = None
    status: Optional[str] = None # e.g. "ESTABLISHED"
    url: Optional[str] = None # e.g. "https://malicious.com"
    title: Optional[str] = None # e.g. "Login Page"


class EnrichedAlert(SIEMAlert):
    matched_indicators: List[ThreatIndicator] = []
    risk_score: int
    summary: Optional[str] = None
    attack_graph: Optional[Any] = None  # Placeholder for graph data

class CorrelationIncident(BaseModel):
    id: str
    title: str
    severity: str # "Critical", "High"
    alerts: List[EnrichedAlert]
    mitre_chain: List[str] # List of techniques e.g. ["T1046", "T1190"]
    confidence: float # 0.0 to 1.0
    status: str = "Open" # Open, remediated

class ThreatReport(BaseModel):
    alerts: List[EnrichedAlert]
    incidents: List[CorrelationIncident]
    total_alerts: int
    high_risk_count: int

