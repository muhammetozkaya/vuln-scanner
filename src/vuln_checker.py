import json
import os
import re

# Project root is one level above this file (src/ -> project root)
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
_DEFAULT_DB_PATH = os.path.join(_PROJECT_ROOT, 'data', 'cve_database.json')

class VulnerabilityChecker:
    def __init__(self, db_path=_DEFAULT_DB_PATH):
        self.db_path = db_path
        self.cve_data = self._load_database()

    def _load_database(self):
        """Loads the CVE database from the JSON file."""
        if not os.path.exists(self.db_path):
            return []
        try:
            with open(self.db_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except json.JSONDecodeError:
            print(f"Error: Could not parse database file {self.db_path}.")
            return []

    def check_vulnerabilities(self, service_banner):
        """
        Checks a given service banner against the CVE database.
        Returns a list of matching vulnerabilities.
        """
        if not service_banner:
            return []

        matched_cves = []
        service_banner_lower = service_banner.lower()

        for cve in self.cve_data:
            service_name = cve.get('service', '').lower()
            version = cve.get('version', '').lower()

            # A very simplistic heuristic: if both the service name and the version 
            # string are found in the banner, we consider it a match.
            # In a real-world scenario, regex based exact version matching is better.
            if service_name and version:
                if service_name in service_banner_lower and version in service_banner_lower:
                    matched_cves.append(cve)

        return matched_cves

    def extract_service_info(self, banner):
        """
        Attempts to extract the service name and version from a raw banner.
        Example: 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1' -> ('OpenSSH', '8.2p1')
        """
        banner_str = banner.decode('utf-8', errors='ignore').strip()
        
        # very basic heuristics for common services
        if "SSH" in banner_str:
            match = re.search(r'(OpenSSH)[_ -]([0-9a-zA-Z.]+)', banner_str, re.IGNORECASE)
            if match:
                return match.group(1), match.group(2)
        elif "FTP" in banner_str or "vsFTPd" in banner_str or "ProFTPD" in banner_str:
             match = re.search(r'(vsFTPd|ProFTPD)[ -]([0-9a-zA-Z.]+)', banner_str, re.IGNORECASE)
             if match:
                 return match.group(1), match.group(2)
        elif "Apache" in banner_str:
             match = re.search(r'(Apache)/([0-9a-zA-Z.]+)', banner_str, re.IGNORECASE)
             if match:
                 return match.group(1), match.group(2)
        elif "nginx" in banner_str.lower():
             match = re.search(r'(nginx)/([0-9a-zA-Z.]+)', banner_str, re.IGNORECASE)
             if match:
                 return match.group(1), match.group(2)
        elif "Microsoft-IIS" in banner_str:
             match = re.search(r'(Microsoft-IIS)/([0-9a-zA-Z.]+)', banner_str, re.IGNORECASE)
             if match:
                 return match.group(1), match.group(2)

        return None, None
