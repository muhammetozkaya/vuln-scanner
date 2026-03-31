import pytest
import sys
import os
from unittest.mock import patch

# path correction: allow imports from src/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from scanner import parse_ports
from vuln_checker import VulnerabilityChecker


# ─── Port Parsing Tests ──────────────────────────────────────────────────────

def test_parse_single_port():
    assert parse_ports("80") == [80]

def test_parse_multiple_ports():
    assert sorted(parse_ports("80,443")) == [80, 443]

def test_parse_port_range():
    assert sorted(parse_ports("1-5")) == [1, 2, 3, 4, 5]

def test_parse_mixed_ports():
    assert sorted(parse_ports("21,22,80-82")) == [21, 22, 80, 81, 82]


# ─── VulnerabilityChecker Tests ──────────────────────────────────────────────

@patch("vuln_checker.os.path.exists", return_value=False)
def test_vuln_checker_missing_db_returns_empty(mock_exists):
    checker = VulnerabilityChecker()
    assert checker.check_vulnerabilities("Apache/2.4.49") == []

def test_check_vulnerabilities_match():
    checker = VulnerabilityChecker()
    checker.cve_data = [
        {"service": "Apache", "version": "2.4.49", "cve_id": "CVE-2021-41773", "severity": "High", "cvss": 7.5, "description": "Path traversal"}
    ]
    matches = checker.check_vulnerabilities("Server: Apache/2.4.49 (Unix)")
    assert len(matches) == 1
    assert matches[0]["cve_id"] == "CVE-2021-41773"

def test_check_vulnerabilities_no_match():
    checker = VulnerabilityChecker()
    checker.cve_data = [
        {"service": "Apache", "version": "2.4.49", "cve_id": "CVE-2021-41773", "severity": "High", "cvss": 7.5, "description": "Path traversal"}
    ]
    matches = checker.check_vulnerabilities("Server: nginx/1.18.0 (Ubuntu)")
    assert len(matches) == 0


# ─── Banner Parsing Tests ─────────────────────────────────────────────────────

def test_extract_openssh_service():
    checker = VulnerabilityChecker()
    banner = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1"
    svc_name, svc_ver = checker.extract_service_info(banner)
    assert svc_name == "OpenSSH"
    assert svc_ver == "8.2p1"

def test_extract_vsftpd_service():
    checker = VulnerabilityChecker()
    banner = b"220 (vsFTPd 2.3.4)"
    svc_name, svc_ver = checker.extract_service_info(banner)
    assert svc_name == "vsFTPd"
    assert svc_ver == "2.3.4"

def test_extract_apache_service():
    checker = VulnerabilityChecker()
    banner = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
    svc_name, svc_ver = checker.extract_service_info(banner)
    assert svc_name == "Apache"
    assert svc_ver == "2.4.49"

def test_extract_unknown_service():
    checker = VulnerabilityChecker()
    banner = b"Some Unknown Service Response"
    svc_name, svc_ver = checker.extract_service_info(banner)
    assert svc_name is None
    assert svc_ver is None
