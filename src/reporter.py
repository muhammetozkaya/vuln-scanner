import os
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

class Reporter:
    def __init__(self, target, output_dir=None):
        self.target = target
        self.output_dir = output_dir
        self.results = []
        
        # Color palette for different severity levels
        self.severity_colors = {
            "Critical": Fore.RED + Style.BRIGHT,
            "High": Fore.LIGHTRED_EX + Style.BRIGHT,
            "Medium": Fore.YELLOW + Style.BRIGHT,
            "Low": Fore.GREEN + Style.BRIGHT,
            "Info": Fore.CYAN
        }

    def add_result(self, port, state, service, banner, vulnerabilities):
        """Adds a scanning result to the report payload."""
        self.results.append({
            "port": port,
            "state": state,
            "service": service,
            "banner": banner.decode('utf-8', errors='ignore').strip() if banner else "No banner",
            "vulnerabilities": vulnerabilities
        })
        self._print_terminal(port, state, banner, vulnerabilities)

    def _print_terminal(self, port, state, banner, vulnerabilities):
        """Prints formatted result to the terminal."""
        banner_str = banner.decode('utf-8', errors='ignore').strip() if banner else "No banner"
        
        print(f"[*] Port {port:5} | State: {state:8} | Banner: {banner_str}")

        if vulnerabilities:
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'Info')
                cve_id = vuln.get('cve_id', 'Unknown CVE')
                desc = vuln.get('description', 'No description provided')
                cvss = vuln.get('cvss', 'N/A')
                service_identified = f"{vuln.get('service')} {vuln.get('version')}"

                color = self.severity_colors.get(severity, Fore.WHITE)
                print(f"    └ {color}[{severity.upper()}] [{cve_id}] {service_identified} detected! "
                      f"(CVSS: {cvss} - {desc}){Style.RESET_ALL}")

    def print_summary(self, total_ports):
        """Prints a colored terminal summary of the scan."""
        open_ports = [r for r in self.results if r['state'] == 'open']
        total_vulns = sum(len(r['vulnerabilities']) for r in open_ports)
        
        print("\n" + "="*50)
        print(Fore.CYAN + Style.BRIGHT + f"SCAN SUMMARY FOR {self.target}")
        print("="*50 + Style.RESET_ALL)
        print(f"Total Ports Scanned : {total_ports}")
        print(f"Open Ports Found    : {len(open_ports)}")
        print(f"Vulnerabilities Hit : {total_vulns}")
        
        # Count severities
        sev_count = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for r in open_ports:
             for v in r['vulnerabilities']:
                 sev = v.get('severity', 'Low')
                 if sev in sev_count:
                     sev_count[sev] += 1
                     
        if total_vulns > 0:
            print("\nVulnerability Breakdown:")
            for sev, count in sev_count.items():
                if count > 0:
                    color = self.severity_colors.get(sev, Fore.WHITE)
                    print(f"  - {color}[{sev.upper()}]: {count}{Style.RESET_ALL}")
        print("="*50 + "\n")

    def generate_html_report(self):
        """Generates an aesthetic HTML report."""
        if not self.output_dir:
            return

        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

        report_path = os.path.join(self.output_dir, f"scan_report_{self.target.replace('.', '_')}.html")
        
        open_ports = [r for r in self.results if r['state'] == 'open']
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Vulnerability Scan Report - {self.target}</title>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f7f6; color: #333; margin: 0; padding: 20px; }}
                .container {{ max-width: 900px; margin: 0 auto; background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
                h1 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
                h2 {{ color: #34495e; margin-top: 30px; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background-color: #34495e; color: white; }}
                tr:hover {{ background-color: #f1f1f1; }}
                .badge {{ padding: 5px 10px; border-radius: 4px; font-weight: bold; color: #fff; font-size: 0.9em; }}
                .critical {{ background-color: #e74c3c; }}
                .high {{ background-color: #e67e22; }}
                .medium {{ background-color: #f1c40f; color: #333; }}
                .low {{ background-color: #2ecc71; }}
                .vuln-desc {{ font-size: 0.9em; color: #666; margin-top: 5px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Network Vulnerability Report</h1>
                <p><strong>Target:</strong> {self.target}</p>
                <p><strong>Open Ports:</strong> {len(open_ports)}</p>
                
                <h2>Scan Details</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Port</th>
                            <th>State</th>
                            <th>Banner Details</th>
                        </tr>
                    </thead>
                    <tbody>
        """

        for r in open_ports:
            html_content += f"""
                        <tr>
                            <td><strong>{r['port']}</strong></td>
                            <td><span style="color: green;">{r['state']}</span></td>
                            <td>
                                <div>{r['banner']}</div>
            """
            
            if r['vulnerabilities']:
                for vuln in r['vulnerabilities']:
                    sev = vuln.get('severity', 'low').lower()
                    cve = vuln.get('cve_id', 'N/A')
                    desc = vuln.get('description', '')
                    html_content += f"""
                                <div style="margin-top: 10px; padding: 10px; border-left: 4px solid #e74c3c; background: #fdf5f5;">
                                    <span class="badge {sev}">{sev.upper()}</span> <strong>{cve}</strong> (CVSS: {vuln.get('cvss')})
                                    <div class="vuln-desc">{desc}</div>
                                </div>
                    """
            
            html_content += """
                            </td>
                        </tr>
            """

        html_content += """
                    </tbody>
                </table>
                
                <div style="margin-top: 40px; text-align: center; color: #7f8c8d; font-size: 0.9em;">
                    <p>Generated by Network Vulnerability Scanner | Author: Muhammet Özkaya</p>
                </div>
            </div>
        </body>
        </html>
        """

        try:
             with open(report_path, 'w', encoding='utf-8') as f:
                 f.write(html_content)
             print(Fore.GREEN + f"[+] HTML Report successfully generated at {report_path}" + Style.RESET_ALL)
        except Exception as e:
             print(Fore.RED + f"[-] Error generating HTML report: {e}" + Style.RESET_ALL)
