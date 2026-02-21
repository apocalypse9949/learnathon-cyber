import os
import shutil
import sqlite3
import tempfile
from datetime import datetime

path = os.path.join(os.environ.get('LOCALAPPDATA', ''), r"Microsoft\Edge\User Data\Default\History")
print(f"Checking path: {path}")

if not os.path.exists(path):
    print("Path does not exist!")
    exit(1)

temp_dir = tempfile.gettempdir()
temp_path = os.path.join(temp_dir, f"Edge_History_Copy_Debug")

try:
    print(f"Copying to {temp_path}...")
    shutil.copy2(path, temp_path)
    print("Copy successful.")
    
    conn = sqlite3.connect(temp_path)
    cursor = conn.cursor()
    
    print("Querying database...")
    query = "SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 5"
    cursor.execute(query)
    
    rows = cursor.fetchall()
    print(f"Found {len(rows)} rows.")
    for row in rows:
        print(f" - {row[1]} ({row[0]})")
        
    conn.close()
    os.remove(temp_path)
    print("Done.")
except Exception as e:
    print(f"ERROR: {e}")
