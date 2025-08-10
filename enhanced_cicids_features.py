#!/usr/bin/env python3
"""
Enhanced CICIDS-2017 Feature Extraction System
Better represents actual CICIDS-2017 dataset characteristics
"""

import numpy as np
import pandas as pd

class EnhancedCICIDSFeatureExtractor:
    """Enhanced feature extractor for CICIDS-2017 model"""
    
    def __init__(self):
        # CICIDS-2017 feature names for reference
        self.feature_names = [
            'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Fwd Packet Length Std', 'Backward Packet Length Max',
            'Backward Packet Length Min', 'Backward Packet Length Mean',
            'Backward Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
            'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
            'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max',
            'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std',
            'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags',
            'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length',
            'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
            'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
            'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
            'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
            'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
            'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size',
            'Avg Fwd Segment Size', 'Avg Bwd Segment Size', 'Fwd Header Length.1',
            'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate',
            'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate',
            'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets',
            'Subflow Bwd Bytes', 'Init_Win_bytes_forward', 'Init_Win_bytes_backward',
            'act_data_pkt_fwd', 'min_seg_size_forward', 'Active Mean',
            'Active Std', 'Active Max', 'Active Min', 'Idle Mean',
            'Idle Std', 'Idle Max', 'Idle Min'
        ]
    
    def extract_features(self, log_entry):
        """Extract enhanced CICIDS-2017 features from Wazuh log entry"""
        features = np.zeros(78)
        
        try:
            # Parse log entry
            rule_level = float(log_entry.get('rule.level', 0))
            technique_str = str(log_entry.get('rule.mitre.technique', '')).lower()
            description = str(log_entry.get('rule.description', '')).lower()
            agent_name = str(log_entry.get('agent.name', '')).lower()
            
            # Enhanced attack pattern detection
            attack_patterns = self._detect_attack_patterns(description, technique_str, agent_name, rule_level)
            
            # Generate features based on attack patterns
            features = self._generate_features_from_patterns(attack_patterns, rule_level)
            
        except Exception as e:
            print(f"Error in feature extraction: {e}")
            # Use realistic default values for normal traffic
            features = self._get_default_features()
        
        return features
    
    def _detect_attack_patterns(self, description, technique, agent, rule_level):
        """Detect specific attack patterns from log description"""
        patterns = {
            'is_ddos': False,
            'is_dos': False,
            'is_brute_force': False,
            'is_sql_injection': False,
            'is_xss': False,
            'is_port_scan': False,
            'is_ftp_attack': False,
            'is_ssh_attack': False,
            'is_web_attack': False,
            'is_infiltration': False,
            'is_bot': False,
            'is_heartbleed': False,
            'severity': 'low'
        }
        
        # Severity classification
        if rule_level >= 15:
            patterns['severity'] = 'critical'
        elif rule_level >= 10:
            patterns['severity'] = 'high'
        elif rule_level >= 7:
            patterns['severity'] = 'medium'
        else:
            patterns['severity'] = 'low'
        
        # DDoS/DoS detection
        ddos_keywords = ['ddos', 'denial', 'volume', 'multiple ips', 'high volume', 'overwhelm']
        if any(keyword in description for keyword in ddos_keywords):
            patterns['is_ddos'] = True
            patterns['is_dos'] = True
        
        # Brute force detection
        brute_keywords = ['brute force', 'brute', 'failed login', 'failed attempt', 'multiple failed']
        if any(keyword in description for keyword in brute_keywords):
            patterns['is_brute_force'] = True
        
        # SQL injection detection
        sql_keywords = ['sql', 'injection', 'database', 'query']
        if any(keyword in description for keyword in sql_keywords):
            patterns['is_sql_injection'] = True
            patterns['is_web_attack'] = True
        
        # XSS detection
        xss_keywords = ['xss', 'cross-site', 'scripting', 'javascript']
        if any(keyword in description for keyword in xss_keywords):
            patterns['is_xss'] = True
            patterns['is_web_attack'] = True
        
        # Port scan detection
        scan_keywords = ['scan', 'port', 'nmap', 'reconnaissance', 'network service']
        if any(keyword in description for keyword in scan_keywords):
            patterns['is_port_scan'] = True
        
        # FTP attack detection
        if 'ftp' in description and ('failed' in description or 'attempt' in description):
            patterns['is_ftp_attack'] = True
        
        # SSH attack detection
        if 'ssh' in description and ('failed' in description or 'attempt' in description):
            patterns['is_ssh_attack'] = True
        
        # Web attack detection
        web_keywords = ['web', 'http', 'form', 'login', 'application']
        if any(keyword in description for keyword in web_keywords):
            patterns['is_web_attack'] = True
        
        # Infiltration detection
        infiltration_keywords = ['infiltration', 'unauthorized', 'breach', 'compromise']
        if any(keyword in description for keyword in infiltration_keywords):
            patterns['is_infiltration'] = True
        
        # Bot detection
        bot_keywords = ['bot', 'automated', 'repetitive', 'pattern']
        if any(keyword in description for keyword in bot_keywords):
            patterns['is_bot'] = True
        
        # Heartbleed detection
        if 'heartbleed' in description or 'ssl' in description:
            patterns['is_heartbleed'] = True
        
        return patterns
    
    def _generate_features_from_patterns(self, patterns, rule_level):
        """Generate CICIDS features based on detected attack patterns"""
        features = np.zeros(78)
        
        # Base values for normal traffic
        base_flow_duration = 100000
        base_packets = 100
        base_length = 1000
        base_packet_size = 0.6
        base_flow_rate = 0.3
        base_iat = 0.6
        
        # Adjust based on severity
        severity_multiplier = {
            'low': 1.0,
            'medium': 2.0,
            'high': 5.0,
            'critical': 10.0
        }
        
        multiplier = severity_multiplier[patterns['severity']]
        
        # Flow Duration (Feature 0)
        if patterns['is_ddos']:
            features[0] = 2000000  # Very long for DDoS
        elif patterns['is_port_scan']:
            features[0] = 1500000  # Long for scanning
        elif patterns['is_brute_force']:
            features[0] = 800000   # Medium-long for brute force
        else:
            features[0] = base_flow_duration * multiplier
        
        # Total Fwd Packets (Feature 1)
        if patterns['is_ddos']:
            features[1] = 15000  # Very high for DDoS
        elif patterns['is_port_scan']:
            features[1] = 8000   # High for scanning
        elif patterns['is_brute_force']:
            features[1] = 2000   # High for brute force
        elif patterns['is_sql_injection']:
            features[1] = 800    # Medium for web attacks
        else:
            features[1] = base_packets * multiplier
        
        # Total Backward Packets (Feature 2)
        features[2] = features[1] * 0.3
        
        # Total Length of Fwd Packets (Feature 3)
        if patterns['is_ddos']:
            features[3] = 12000  # Large for DDoS
        elif patterns['is_sql_injection']:
            features[3] = 8000   # Large for database attacks
        elif patterns['is_web_attack']:
            features[3] = 3000   # Medium for web attacks
        else:
            features[3] = base_length * multiplier
        
        # Total Length of Bwd Packets (Feature 4)
        features[4] = features[3] * 0.4
        
        # Fwd Packet Length Statistics (Features 5-8)
        if patterns['is_ddos']:
            features[5] = 0.3    # Max (smaller packets for DDoS)
            features[6] = 0.02   # Min
            features[7] = 0.1    # Mean
            features[8] = 0.05   # Std
        elif patterns['is_port_scan']:
            features[5] = 0.4    # Max
            features[6] = 0.05   # Min
            features[7] = 0.15   # Mean
            features[8] = 0.08   # Std
        elif patterns['is_sql_injection']:
            features[5] = 0.8    # Max
            features[6] = 0.2    # Min
            features[7] = 0.6    # Mean
            features[8] = 0.3    # Std
        elif patterns['is_brute_force']:
            features[5] = 0.9    # Max
            features[6] = 0.1    # Min
            features[7] = 0.5    # Mean
            features[8] = 0.2    # Std
        else:
            features[5] = base_packet_size
            features[6] = 0.2
            features[7] = 0.4
            features[8] = 0.2
        
        # Backward Packet Length Statistics (Features 9-12)
        features[9] = features[5] * 0.7   # Max
        features[10] = features[6] * 0.8  # Min
        features[11] = features[7] * 0.6  # Mean
        features[12] = features[8] * 0.8  # Std
        
        # Flow Bytes/s (Feature 13)
        if patterns['is_ddos']:
            features[13] = 0.95  # Very high for DDoS
        elif patterns['is_port_scan']:
            features[13] = 0.8   # High for scanning
        elif patterns['is_brute_force']:
            features[13] = 0.7   # High for brute force
        else:
            features[13] = 0.5   # Normal
        
        # Flow Packets/s (Feature 14)
        if patterns['is_ddos']:
            features[14] = 0.98  # Very high for DDoS
        elif patterns['is_port_scan']:
            features[14] = 0.85  # High for scanning
        elif patterns['is_brute_force']:
            features[14] = 0.8   # High for brute force
        else:
            features[14] = base_flow_rate
        
        # Flow IAT Statistics (Features 15-18)
        if patterns['is_ddos']:
            features[15] = 0.02  # Mean (very fast)
            features[16] = 0.05  # Std
            features[17] = 0.01  # Max
            features[18] = 0.02  # Min
        elif patterns['is_port_scan']:
            features[15] = 0.05  # Mean
            features[16] = 0.1   # Std
            features[17] = 0.02  # Max
            features[18] = 0.05  # Min
        elif patterns['is_brute_force']:
            features[15] = 0.2   # Mean
            features[16] = 0.3   # Std
            features[17] = 0.1   # Max
            features[18] = 0.15  # Min
        else:
            features[15] = base_iat
            features[16] = 0.4
            features[17] = 0.3
            features[18] = 0.2
        
        # Fwd IAT Statistics (Features 19-22)
        if patterns['is_ddos']:
            features[19] = 0.02  # Total
            features[20] = 0.02  # Mean
            features[21] = 0.03  # Std
            features[22] = 0.01  # Max
            features[23] = 0.02  # Min
        elif patterns['is_port_scan']:
            features[19] = 0.05  # Total
            features[20] = 0.05  # Mean
            features[21] = 0.08  # Std
            features[22] = 0.02  # Max
            features[23] = 0.05  # Min
        else:
            features[19] = 0.3   # Total
            features[20] = 0.3   # Mean
            features[21] = 0.2   # Std
            features[22] = 0.1   # Max
            features[23] = 0.2   # Min
        
        # Bwd IAT Statistics (Features 24-27)
        features[24] = features[19] * 1.5  # Total
        features[25] = features[20] * 1.5  # Mean
        features[26] = features[21] * 1.5  # Std
        features[27] = features[22] * 1.5  # Max
        features[28] = features[23] * 1.5  # Min
        
        # Flag counts (Features 29-35)
        if patterns['is_ddos']:
            features[29] = 0.1   # Fwd PSH
            features[30] = 0.1   # Bwd PSH
            features[31] = 0.1   # Fwd URG
            features[32] = 0.1   # Bwd URG
        else:
            features[29] = 0.5   # Fwd PSH
            features[30] = 0.5   # Bwd PSH
            features[31] = 0.1   # Fwd URG
            features[32] = 0.1   # Bwd URG
        
        # Header lengths (Features 33-34)
        if patterns['is_web_attack']:
            features[33] = 0.8   # Fwd header length
            features[34] = 0.6   # Bwd header length
        else:
            features[33] = 0.5   # Fwd header length
            features[34] = 0.5   # Bwd header length
        
        # Packets/s (Features 35-36)
        features[35] = features[14] * 0.8  # Fwd packets/s
        features[36] = features[14] * 0.2  # Bwd packets/s
        
        # Packet length statistics (Features 37-40)
        features[37] = features[6]  # Min packet length
        features[38] = features[5]  # Max packet length
        features[39] = features[7]  # Mean packet length
        features[40] = features[8]  # Std packet length
        features[41] = features[8] ** 2  # Variance
        
        # Flag counts (Features 42-48)
        if patterns['is_ddos']:
            features[42] = 0.1   # FIN
            features[43] = 0.9   # SYN
            features[44] = 0.1   # RST
            features[45] = 0.1   # PSH
            features[46] = 0.1   # ACK
            features[47] = 0.1   # URG
            features[48] = 0.1   # CWE
            features[49] = 0.1   # ECE
        else:
            features[42] = 0.5   # FIN
            features[43] = 0.5   # SYN
            features[44] = 0.1   # RST
            features[45] = 0.5   # PSH
            features[46] = 0.5   # ACK
            features[47] = 0.1   # URG
            features[48] = 0.1   # CWE
            features[49] = 0.1   # ECE
        
        # Flow characteristics (Features 50-51)
        features[50] = 0.3  # Down/Up ratio
        features[51] = features[39]  # Average packet size
        
        # Segment sizes (Features 52-53)
        features[52] = features[39] * 1.2  # Avg Fwd segment size
        features[53] = features[39] * 0.8  # Avg Bwd segment size
        
        # Header length (Feature 54)
        features[54] = features[33]  # Fwd header length
        
        # Bulk transfer characteristics (Features 55-60)
        if patterns['is_ddos']:
            features[55] = 0.1   # Fwd avg bytes/bulk
            features[56] = 0.1   # Fwd avg packets/bulk
            features[57] = 0.1   # Fwd avg bulk rate
            features[58] = 0.1   # Bwd avg bytes/bulk
            features[59] = 0.1   # Bwd avg packets/bulk
            features[60] = 0.1   # Bwd avg bulk rate
        else:
            features[55] = 0.5   # Fwd avg bytes/bulk
            features[56] = 0.5   # Fwd avg packets/bulk
            features[57] = 0.5   # Fwd avg bulk rate
            features[58] = 0.5   # Bwd avg bytes/bulk
            features[59] = 0.5   # Bwd avg packets/bulk
            features[60] = 0.5   # Bwd avg bulk rate
        
        # Subflow characteristics (Features 61-64)
        features[61] = features[1] * 0.8  # Subflow Fwd packets
        features[62] = features[3] * 0.8  # Subflow Fwd bytes
        features[63] = features[2] * 0.8  # Subflow Bwd packets
        features[64] = features[4] * 0.8  # Subflow Bwd bytes
        
        # Window sizes (Features 65-66)
        if patterns['is_ddos']:
            features[65] = 0.1   # Init Win bytes forward
            features[66] = 0.1   # Init Win bytes backward
        else:
            features[65] = 0.5   # Init Win bytes forward
            features[66] = 0.5   # Init Win bytes backward
        
        # Data packet characteristics (Features 67-68)
        features[67] = features[1] * 0.9  # Act data pkt fwd
        features[68] = features[37]  # Min seg size forward
        
        # Active/Idle time statistics (Features 69-76)
        if patterns['is_ddos']:
            features[69] = 0.02  # Active mean
            features[70] = 0.01  # Active std
            features[71] = 0.05  # Active max
            features[72] = 0.01  # Active min
            features[73] = 0.98  # Idle mean
            features[74] = 0.01  # Idle std
            features[75] = 0.99  # Idle max
            features[76] = 0.97  # Idle min
        else:
            features[69] = 0.3   # Active mean
            features[70] = 0.2   # Active std
            features[71] = 0.5   # Active max
            features[72] = 0.1   # Active min
            features[73] = 0.7   # Idle mean
            features[74] = 0.3   # Idle std
            features[75] = 0.9   # Idle max
            features[76] = 0.5   # Idle min
        
        # Last feature (Feature 77)
        features[77] = 0.5  # Default value
        
        return features
    
    def _get_default_features(self):
        """Get default features for normal traffic"""
        features = np.zeros(78)
        
        # Set realistic default values for normal traffic
        features[0] = 100000   # Flow duration
        features[1] = 100       # Total Fwd packets
        features[2] = 30        # Total Backward packets
        features[3] = 1000      # Total Length of Fwd packets
        features[4] = 400       # Total Length of Bwd packets
        features[5] = 0.6       # Fwd packet length max
        features[6] = 0.2       # Fwd packet length min
        features[7] = 0.4       # Fwd packet length mean
        features[8] = 0.2       # Fwd packet length std
        
        # Set other features to reasonable defaults
        for i in range(9, 78):
            if i < 30:
                features[i] = 0.5
            elif i < 50:
                features[i] = 0.3
            else:
                features[i] = 0.4
        
        return features

# Test the enhanced feature extractor
if __name__ == "__main__":
    extractor = EnhancedCICIDSFeatureExtractor()
    
    # Test cases
    test_logs = [
        {
            'rule.level': '15',
            'rule.mitre.technique': 'Network Denial of Service',
            'rule.description': 'High volume of HTTP requests detected from multiple IPs, potential DDoS attack.',
            'agent.name': 'web-server'
        },
        {
            'rule.level': '14',
            'rule.mitre.technique': 'Exploit Public-Facing Application',
            'rule.description': 'SQL injection attempt detected in login form.',
            'agent.name': 'database-server'
        },
        {
            'rule.level': '8',
            'rule.mitre.technique': 'Network Service Scanning',
            'rule.description': 'Port scanning activity detected from IP 10.0.0.50, scanning ports 20-1024.',
            'agent.name': 'network-monitor'
        }
    ]
    
    for i, log in enumerate(test_logs):
        print(f"\n{'='*60}")
        print(f"Test Case {i+1}: {log['rule.description'][:50]}...")
        print('-' * 60)
        
        features = extractor.extract_features(log)
        
        print(f"Flow Duration: {features[0]:.0f}")
        print(f"Total Fwd Packets: {features[1]:.0f}")
        print(f"Total Length Fwd: {features[3]:.0f}")
        print(f"Fwd Packet Length Max: {features[5]:.3f}")
        print(f"Flow Packets/s: {features[14]:.3f}")
        print(f"Flow IAT Mean: {features[15]:.3f}")
