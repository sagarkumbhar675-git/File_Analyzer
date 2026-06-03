import requests

class VirusTotalClient:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3/files/"

    def check_hash(self, file_hash: str) -> dict:
        if not self.api_key or "YOUR_" in self.api_key:
            return {"status": "skipped", "message": "No valid API key provided."}

        headers = {
            "accept": "application/json",
            "x-apikey": self.api_key
        }
        
        try:
            response = requests.get(f"{self.base_url}{file_hash}", headers=headers, timeout=10)
            if response.status_code == 200:
                stats = response.json()['data']['attributes']['last_analysis_stats']
                return {
                    "status": "found",
                    "malicious": stats.get('malicious', 0),
                    "suspicious": stats.get('suspicious', 0),
                    "undetected": stats.get('undetected', 0)
                }
            elif response.status_code == 404:
                return {"status": "clean", "message": "Hash not found in global database (potentially unique/clean)."}
            else:
                return {"status": "error", "message": f"API responded with status code {response.status_code}"}
        except Exception as e:
            return {"status": "error", "message": f"Network error: {str(e)}"}