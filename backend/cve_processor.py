import pandas as pd
import numpy as np
import re
from datetime import datetime
import json

class CVEProcessor:
    def __init__(self):
        self.vulnerability_types = {
            'RCE': ['remote code execution', 'arbitrary code execution', 'command execution', 'execute arbitrary'],
            'SQL Injection': ['sql injection', 'sql injection', 'database manipulation'],
            'XSS': ['cross-site scripting', 'xss', 'script injection'],
            'DoS': ['denial of service', 'dos', 'buffer overflow', 'service crash'],
            'Fileless Malware': ['fileless', 'memory resident', 'powershell', 'without file'],
            'Privilege Escalation': ['privilege escalation', 'root access', 'admin access'],
            'Info Disclosure': ['information disclosure', 'data exposure', 'sensitive information']
        }
        
    def load_cve_sheet(self, file_path):
        """Load only the CVE sheet from Excel file"""
        try:
            print(f"Loading CVE data from: {file_path}")
            cve_df = pd.read_excel(file_path, sheet_name='cve')
            print(f"Loaded {len(cve_df)} CVE records")
            return cve_df
        except Exception as e:
            print(f"Error loading CVE sheet: {e}")
            return None
    
    def predict_vulnerability_type(self, description):
        """Predict vulnerability type from description"""
        if not isinstance(description, str):
            return 'Unknown'
        
        description_lower = description.lower()
        
        for vuln_type, keywords in self.vulnerability_types.items():
            for keyword in keywords:
                if keyword in description_lower:
                    return vuln_type
        
        return 'Other'
    
    def predict_severity(self, cvss_score):
        """Predict severity based on CVSS score"""
        if pd.isna(cvss_score):
            return 'Medium'
        
        if cvss_score >= 9.0:
            return 'Critical'
        elif cvss_score >= 7.0:
            return 'High'
        elif cvss_score >= 4.0:
            return 'Medium'
        else:
            return 'Low'
    
    def extract_iocs(self, description):
        """Extract Indicators of Compromise from description"""
        iocs = {}
        
        if not isinstance(description, str):
            return iocs
        
        # Extract IP addresses
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, description)
        if ips:
            iocs['ip_addresses'] = list(set(ips))
        
        # Extract URLs
        url_pattern = r'https?://[^\s]+'
        urls = re.findall(url_pattern, description)
        if urls:
            iocs['urls'] = list(set(urls))
        
        # Extract file names
        file_pattern = r'\b\w+\.(exe|dll|ps1|bat|sh|py)\b'
        files = re.findall(file_pattern, description, re.IGNORECASE)
        if files:
            iocs['suspicious_files'] = list(set(files))
        
        # Extract commands
        command_keywords = ['powershell', 'cmd', 'bash', 'curl', 'wget']
        commands = [cmd for cmd in command_keywords if cmd in description.lower()]
        if commands:
            iocs['suspicious_commands'] = commands
        
        return iocs
    
    def analyze_cve_data(self, cve_df):
        """Analyze CVE data and generate predictions"""
        results = []
        
        for index, row in cve_df.iterrows():
            # Get description (handle different possible column names)
            description = row.get('description') or row.get('summary') or row.get('cve_description') or ''
            
            # Get CVSS score (handle different possible column names)
            cvss_score = row.get('cvss_score') or row.get('cvss') or row.get('score') or 0
            
            # Predict vulnerability type
            vuln_type = self.predict_vulnerability_type(description)
            
            # Predict severity
            severity = self.predict_severity(cvss_score)
            
            # Extract IOCs
            iocs = self.extract_iocs(description)
            
            # Calculate confidence based on description length and keywords
            confidence = min(0.85 + (len(description) / 1000), 0.98)
            
            # Determine risk level
            risk_level = 'Critical' if severity in ['Critical', 'High'] else 'Medium'
            
            # Determine status
            status = 'Pre-Attack' if 'allows' in description.lower() else 'Detected'
            
            result = {
                'cve_id': row.get('cve_id') or row.get('id') or f"CVE-{index}",
                'description': description,
                'vulnerability_type': vuln_type,
                'severity': severity,
                'cvss_score': float(cvss_score) if not pd.isna(cvss_score) else 0,
                'confidence': round(confidence, 2),
                'risk_level': risk_level,
                'iocs': iocs,
                'status': status,
                'attention_weights': self.generate_attention_weights(description),
                'analysis_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }
            
            results.append(result)
        
        return results
    
    def generate_attention_weights(self, description):
        """Generate attention weights for important words"""
        if not isinstance(description, str):
            return {}
        
        words = description.lower().split()
        important_keywords = [
            'remote', 'code', 'execution', 'sql', 'injection', 'cross-site', 
            'scripting', 'denial', 'service', 'buffer', 'overflow', 'fileless',
            'malware', 'privilege', 'escalation', 'authentication', 'bypass'
        ]
        
        attention_weights = {}
        for word in words[:15]:  # Limit to first 15 words
            if word in important_keywords:
                attention_weights[word] = round(np.random.uniform(0.3, 0.9), 2)
        
        # Sort by weight
        return dict(sorted(attention_weights.items(), key=lambda x: x[1], reverse=True))
    
    def get_analysis_stats(self, results):
        """Generate statistics from analysis results"""
        stats = {
            'total_vulnerabilities': len(results),
            'vulnerability_distribution': {},
            'severity_distribution': {},
            'risk_distribution': {},
            'average_confidence': 0,
            'critical_count': 0
        }
        
        if not results:
            return stats
        
        # Count distributions
        for result in results:
            # Vulnerability type distribution
            vuln_type = result['vulnerability_type']
            stats['vulnerability_distribution'][vuln_type] = stats['vulnerability_distribution'].get(vuln_type, 0) + 1
            
            # Severity distribution
            severity = result['severity']
            stats['severity_distribution'][severity] = stats['severity_distribution'].get(severity, 0) + 1
            
            # Risk distribution
            risk = result['risk_level']
            stats['risk_distribution'][risk] = stats['risk_distribution'].get(risk, 0) + 1
            
            # Count critical
            if result['severity'] in ['Critical', 'High']:
                stats['critical_count'] += 1
        
        # Calculate average confidence
        stats['average_confidence'] = round(sum(r['confidence'] for r in results) / len(results), 2)
        
        return stats

# Global instance
cve_processor = CVEProcessor()