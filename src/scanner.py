import socket
import threading
import argparse
import sys
import os

# Ensure src/ is on the path when running from any working directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from concurrent.futures import ThreadPoolExecutor, as_completed
from vuln_checker import VulnerabilityChecker
from reporter import Reporter
from colorama import Fore, Style, init

init(autoreset=True)

class Scanner:
    def __init__(self, target, ports, output_dir=None, threads=100):
        self.target = target
        self.ports = ports
        self.output_dir = output_dir
        self.threads = threads
        self.vuln_checker = VulnerabilityChecker()
        self.reporter = Reporter(target, output_dir)

        # resolve hostname if domain is given
        try:
            self.target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            print(Fore.RED + f"[-] Error: Unresolved address {target}" + Style.RESET_ALL)
            sys.exit(1)

    def grab_banner(self, sock):
        """Attempts to grab the service banner from a connected socket."""
        try:
            # Send a generic payload to trigger a response
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            sock.settimeout(2.0)
            banner = sock.recv(1024)
            return banner
        except Exception:
            try:
                # Sometimes just waiting for recv works (e.g., SSH, FTP)
                sock.settimeout(2.0)
                banner = sock.recv(1024)
                return banner
            except:
                return None

    def scan_port(self, port):
        """Scans a single port and performs banner grabbing if open."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.0)
                result = sock.connect_ex((self.target_ip, port))
                
                if result == 0:
                    banner = self.grab_banner(sock)
                    
                    # Vulnerability check logic
                    vulnerabilities = []
                    service = "Unknown"
                    if banner:
                         banner_str = banner.decode('utf-8', errors='ignore')
                         vulnerabilities = self.vuln_checker.check_vulnerabilities(banner_str)
                         svc_name, svc_ver = self.vuln_checker.extract_service_info(banner)
                         if svc_name:
                             service = f"{svc_name} {svc_ver if svc_ver else ''}".strip()
                    
                    self.reporter.add_result(port, "open", service, banner, vulnerabilities)
                    return True
        except Exception as e:
            pass
        return False

    def run(self):
        """Executes the multithreaded scanning process."""
        print(Fore.CYAN + f"\n[*] Starting scan on {self.target} ({self.target_ip}) at {len(self.ports)} ports..." + Style.RESET_ALL)
        print("-" * 60)

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # submit all ports to the thread pool
            futures = {executor.submit(self.scan_port, port): port for port in self.ports}
            
            # Wait for completion (optional progress tracking could be added here)
            for future in as_completed(futures):
                pass
                
        # Generate summary and reports after all threads finish
        self.reporter.print_summary(len(self.ports))
        
        if self.output_dir:
             self.reporter.generate_html_report()


def parse_ports(port_str):
    """Parses standard comma-separated or range port notations."""
    ports = set()
    parts = port_str.split(',')
    for part in parts:
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return list(ports)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Vulnerability Scanner by Muhammet Özkaya")
    parser.add_argument("-t", "--target", required=True, help="Target IP or Domain (e.g., 192.168.1.1 or target.com)")
    parser.add_argument("-p", "--ports", required=True, help="Ports to scan (e.g., 80,443 or 1-1000)")
    parser.add_argument("-o", "--output", help="Directory to save the HTML report (e.g., reports/)")
    parser.add_argument("--threads", type=int, default=100, help="Number of concurrent threads (default: 100)")
    
    args = parser.parse_args()
    
    try:
        ports_list = parse_ports(args.ports)
    except ValueError:
        print(Fore.RED + "[-] Invalid port format. Use comma separated or range (e.g., 21,22,80-100)" + Style.RESET_ALL)
        sys.exit(1)

    scanner = Scanner(args.target, ports_list, args.output, args.threads)
    
    try:
        scanner.run()
    except KeyboardInterrupt:
        print(Fore.RED + "\n[!] Scan interrupted by user." + Style.RESET_ALL)
        sys.exit(0)
