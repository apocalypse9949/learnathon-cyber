from datetime import datetime, timedelta
import psutil
import socket
import os
import shutil
import sqlite3
import tempfile
from typing import List, Optional
from app.models.schemas import ThreatIndicator, SIEMAlert, CorrelationIncident

class BrowserForensics:
    def __init__(self):
        self.history_paths = {
            "Chrome": os.path.join(os.environ.get('LOCALAPPDATA', ''), r"Google\Chrome\User Data\Default\History"),
            "Edge": os.path.join(os.environ.get('LOCALAPPDATA', ''), r"Microsoft\Edge\User Data\Default\History")
        }
        # Track the raw Last Visit Time (Windows Epoch Microseconds) for each browser
        self.last_cursor_time = {
            "Chrome": 0,
            "Edge": 0
        }

    def fetch_history(self) -> List[dict]:
        results = []
        for browser, path in self.history_paths.items():
            if not os.path.exists(path):
                continue
                
            # Copy to temp file to avoid lock
            temp_dir = tempfile.gettempdir()
            temp_path = os.path.join(temp_dir, f"{browser}_History_Copy")
            try:
                shutil.copy2(path, temp_path)
                
                conn = sqlite3.connect(temp_path)
                cursor = conn.cursor()
                
                # Fetch items NEWER than the last check
                # We order by time ASC ending so we can process them in order, 
                # but for a feed usually we want latest. 
                # Let's get everything newer than our last cursor.
                last_time = self.last_cursor_time.get(browser, 0)
                
                query = "SELECT url, title, last_visit_time FROM urls WHERE last_visit_time > ? ORDER BY last_visit_time DESC LIMIT 20"
                cursor.execute(query, (last_time,))
                
                rows = cursor.fetchall()
                
                # Update our cursor to the newest item found
                if rows:
                    # rows[0] is the newest because of ORDER BY DESC
                    newest_time = rows[0][2]
                    self.last_cursor_time[browser] = max(last_time, newest_time)
                
                for row in rows:
                    url, title, raw_time = row
                    
                    if url and title:
                        results.append({
                            "browser": browser,
                            "url": url,
                            "title": title,
                            "timestamp": datetime.now(), # Alert timestamp
                            "raw_time": raw_time # Included for debugging/dedupe if needed
                        })
                
                conn.close()
                os.remove(temp_path)
            except Exception as e:
                # print(f"Error reading {browser} history: {e}") # Reduce noise
                pass
            
            # Ensure temp file is cleaned up even on error
            if os.path.exists(temp_path):
                try: os.remove(temp_path)
                except: pass
                
        return results

class RealDataStore:
    def __init__(self):
        self.threats: List[ThreatIndicator] = []
        self.logs: List[SIEMAlert] = []
        self.incidents: List[CorrelationIncident] = []
        self.seen_connections = set()
        self.browser_forensics = BrowserForensics()
        self.generated_history_ids = set()
        
        # Initialize mock threat intel
        self._generate_mock_threat_intel()

    def _generate_mock_threat_intel(self):
        pass

    def fetch_system_logs(self):
        """
        Polls psutil for network connections AND browser history.
        """
        # 1. Network Connections
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                conn_sig = f"{conn.fd}-{conn.status}-{conn.laddr}-{conn.raddr}"
                if conn_sig in self.seen_connections and conn.status == 'ESTABLISHED':
                    continue
                
                self.seen_connections.add(conn_sig)
                if len(self.seen_connections) > 1000:
                    self.seen_connections.clear() # Reset cache

                # Resolve remote IP
                if conn.raddr:
                    dst_ip = conn.raddr.ip
                    dst_port = conn.raddr.port
                else:
                    dst_ip = "0.0.0.0"
                    dst_port = 0

                # Resolve process info
                proc_name = "Unknown"
                try:
                    process = psutil.Process(conn.pid)
                    proc_name = process.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass

                # Create Alert
                log_id = f"net-{len(self.logs) + 1}-{int(datetime.now().timestamp())}"
                alert = SIEMAlert(
                    id=log_id,
                    timestamp=datetime.now(),
                    source_ip=conn.laddr.ip if conn.laddr else "127.0.0.1",
                    destination_ip=dst_ip,
                    event_type="Network Connection",
                    severity="Low",
                    process_name=proc_name,
                    pid=conn.pid,
                    status=conn.status,
                    raw_log=f"Process {proc_name} connection to {dst_ip}"
                )
                self.logs.insert(0, alert)
        except Exception as e:
            print(f"Error fetching network: {e}")

        # 2. Browser History
        try:
            history_items = self.browser_forensics.fetch_history()
            for item in history_items:
                # No complex dedupe needed now, we trust fetch_history to only give us new items.
                # However, for safety in the loop (if fetch_history returns same items in same tick), we can check ID.
                
                log_id = f"hist-{item['browser']}-{item['raw_time']}"
                
                # Check if we already have this specific log ID in our main log store 
                # (unlikely unless loop runs fast, but good safety)
                if any(l.id == log_id for l in self.logs[:50]):
                    continue

                alert = SIEMAlert(
                    id=log_id,
                    timestamp=item['timestamp'],
                    source_ip="Localhost",
                    destination_ip=item['url'][:50], # Truncate for display
                    event_type="Browser Navigation",
                    severity="Low",
                    process_name=item['browser'],
                    pid=0,
                    status="HISTORY",
                    url=item['url'],
                    title=item['title'],
                    raw_log=f"Visited {item['title']} ({item['url']})"
                )
                self.logs.insert(0, alert)
        except Exception as e:
            print(f"Error fetching history: {e}")

        # Keep buffer size manageable
        if len(self.logs) > 200:
            self.logs = self.logs[:200]

store = RealDataStore()

def ingest_threat_data() -> List[ThreatIndicator]:
    return []

def ingest_siem_logs() -> List[SIEMAlert]:
    store.fetch_system_logs()
    return store.logs

def ingest_incidents() -> List[CorrelationIncident]:
    return store.incidents


