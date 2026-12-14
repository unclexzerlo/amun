import requests

API_KEY = "demo-key-not-real-0000"

def fetch_status():
    return requests.get("https://api.example.invalid/status",
                        headers={"Authorization": API_KEY}, timeout=5)
