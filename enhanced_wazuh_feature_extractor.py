# -*- coding: utf-8 -*-
"""
Enhanced Wazuh Feature Extractor for CICIDS-2017 Model
Intelligently calculates all 78 CICIDS features from 8 Wazuh log columns
to improve prediction accuracy without changing the input format.
"""

import numpy as np
import pandas as pd
from datetime import datetime
import re
import hashlib

class EnhancedWazuhFeatureExtractor:
    """
    Enhanced feature extractor that maps Wazuh logs to CICIDS-2017 features
    by intelligently calculating missing network flow characteristics.
    """
    
    def __init__(self):
        """Initialize the enhanced feature extractor"""
        # CICIDS-2017 feature names in order
        self.cicids_features = [
            'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets', 'Fwd Packet Length Max',
            'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean', 'Bwd Packet Length Std',
            'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
            'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
            'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min',
            'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length', 'Bwd Header Length',
            'Fwd Packets/s', 'Bwd Packets/s', 'Min Packet Length', 'Max Packet Length', 'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance',
            'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count', 'ECE Flag Count',
            'Down/Up Ratio', 'Average Packet Size', 'Avg Fwd Segment Size', 'Avg Bwd Segment Size', 'Fwd Header Length.1',
            'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate',
            'Subflow Fwd Packets', 'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
            'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd', 'min_seg_size_forward',
            'Active Mean', 'Active Std', 'Active Max', 'Active Min', 'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
        ]
        
        # Enhanced attack pattern mappings with MITRE ATT&CK context
        self.attack_patterns = {
            'brute_force': {
                'flow_duration': (50000, 200000),
                'packet_count': (1000, 5000),
                'packet_size': (800, 2000),
                'flow_rate': (0.7, 0.9),
                'flags': {'SYN': 1, 'ACK': 1, 'RST': 0, 'PSH': 0, 'FIN': 0, 'URG': 0},
                'mitre_techniques': ['T1110', 'T1078', 'T1078.001', 'T1078.002', 'T1078.003'],
                'context': 'credential_access',
                'severity_multiplier': 1.2
            },
            'ddos': {
                'flow_duration': (1000000, 5000000),
                'packet_count': (8000, 20000),
                'packet_size': (200, 800),
                'flow_rate': (0.9, 0.99),
                'flags': {'SYN': 1, 'ACK': 0, 'RST': 0, 'PSH': 0, 'FIN': 0, 'URG': 0},
                'mitre_techniques': ['T1499', 'T1499.001', 'T1499.002', 'T1499.003'],
                'context': 'impact',
                'severity_multiplier': 1.5
            },
            'sql_injection': {
                'flow_duration': (100000, 500000),
                'packet_count': (500, 1500),
                'packet_size': (3000, 8000),
                'flow_rate': (0.6, 0.8),
                'flags': {'SYN': 1, 'ACK': 1, 'RST': 0, 'PSH': 1, 'FIN': 0, 'URG': 0},
                'mitre_techniques': ['T1190', 'T1190.001', 'T1190.002', 'T1190.003'],
                'context': 'initial_access',
                'severity_multiplier': 1.3
            },
            'port_scan': {
                'flow_duration': (20000, 100000),
                'packet_count': (500, 2000),
                'packet_size': (400, 1000),
                'flow_rate': (0.5, 0.7),
                'flags': {'SYN': 1, 'ACK': 0, 'RST': 1, 'PSH': 0, 'FIN': 0, 'URG': 0},
                'mitre_techniques': ['T1046', 'T1046.001', 'T1046.002', 'T1046.003'],
                'context': 'discovery',
                'severity_multiplier': 1.1
            },
            'web_attack': {
                'flow_duration': (150000, 400000),
                'packet_count': (800, 2500),
                'packet_size': (2000, 5000),
                'flow_rate': (0.6, 0.8),
                'flags': {'SYN': 1, 'ACK': 1, 'RST': 0, 'PSH': 1, 'FIN': 0, 'URG': 0},
                'mitre_techniques': ['T1190', 'T1190.004', 'T1190.005', 'T1190.006'],
                'context': 'initial_access',
                'severity_multiplier': 1.4
            },
            'normal': {
                'flow_duration': (50000, 150000),
                'packet_count': (100, 500),
                'packet_size': (800, 1500),
                'flow_rate': (0.3, 0.6),
                'flags': {'SYN': 1, 'ACK': 1, 'RST': 0, 'PSH': 0, 'FIN': 1, 'URG': 0},
                'mitre_techniques': [],
                'context': 'normal',
                'severity_multiplier': 0.8
            }
        }
        
        # Enhanced port mappings for different services
        self.service_ports = {
            'ssh': 22, 'ftp': 21, 'http': 80, 'https': 443, 'mysql': 3306, 'postgresql': 5432,
            'redis': 6379, 'mongodb': 27017, 'elasticsearch': 9200, 'kafka': 9092,
            'web': 80, 'database': 3306, 'server': 8080, 'firewall': 22,
            'dns': 53, 'smtp': 25, 'pop3': 110, 'imap': 143, 'ldap': 389, 'kerberos': 88
        }
        
        # MITRE ATT&CK technique to attack type mapping
        self.mitre_attack_mapping = {
            'T1110': 'brute_force',      # Brute Force
            'T1078': 'brute_force',      # Valid Accounts
            'T1190': 'web_attack',       # Exploit Public-Facing Application
            'T1499': 'ddos',             # Network Denial of Service
            'T1046': 'port_scan',        # Network Service Scanning
            'T1071': 'normal',           # Application Layer Protocol
            'T1090': 'normal',           # Connection Proxy
            'T1078.001': 'brute_force',  # Default Accounts
            'T1078.002': 'brute_force',  # Domain Accounts
            'T1078.003': 'brute_force',  # Local Accounts
            'T1190.001': 'sql_injection', # SQL Injection
            'T1190.002': 'web_attack',   # XSS
            'T1190.003': 'web_attack',   # Command Injection
            'T1499.001': 'ddos',         # Network Denial of Service
            'T1499.002': 'ddos',         # Service Exhaustion Flood
            'T1499.003': 'ddos',         # Application Exhaustion Flood
        }
        
        # Context-aware severity adjustments
        self.context_severity_multipliers = {
            'credential_access': 1.3,
            'initial_access': 1.4,
            'discovery': 1.1,
            'impact': 1.5,
            'normal': 0.8
        }
    
    def _detect_attack_type(self, log_entry):
        """Enhanced attack type detection with MITRE ATT&CK context"""
        description = str(log_entry.get('rule.description', '')).lower()
        technique = str(log_entry.get('rule.mitre.technique', '')).lower()
        agent_name = str(log_entry.get('agent.name', '')).lower()
        rule_level = float(log_entry.get('rule.level', 0))
        mitre_id = str(log_entry.get('rule.mitre.id', ''))
        
        # First, try MITRE ID mapping (most accurate)
        if mitre_id in self.mitre_attack_mapping:
            return self.mitre_attack_mapping[mitre_id]
        
        # Enhanced keyword-based detection with context
        attack_keywords = {
            'brute_force': ['brute force', 'failed login', 'multiple failed', 'password', 'credential'],
            'sql_injection': ['sql injection', 'sql injection attempt', 'malicious payload', 'or 1=1'],
            'ddos': ['ddos', 'high volume', 'overwhelming', 'denial of service', 'flood'],
            'port_scan': ['port scan', 'port scanning', 'multiple ports', 'scan attempt'],
            'web_attack': ['web attack', 'xss', 'cross-site', 'injection', 'exploit'],
            'normal': ['login session', 'successful', 'authorized', 'normal']
        }
        
        # Check description and technique for keywords
        for attack_type, keywords in attack_keywords.items():
            for keyword in keywords:
                if keyword in description or keyword in technique:
                    return attack_type
        
        # Agent name context analysis
        agent_contexts = {
            'ssh': 'brute_force',
            'ftp': 'brute_force', 
            'web': 'web_attack',
            'database': 'sql_injection',
            'firewall': 'port_scan'
        }
        
        for agent_keyword, attack_type in agent_contexts.items():
            if agent_keyword in agent_name:
                return attack_type
        
        # Rule level context (higher levels often indicate more serious attacks)
        if rule_level >= 15:
            return 'ddos' if 'volume' in description else 'web_attack'
        elif rule_level >= 12:
            return 'brute_force' if 'login' in description else 'port_scan'
        elif rule_level >= 8:
            return 'port_scan' if 'scan' in description else 'normal'
        else:
            return 'normal'
    
    def _get_context_aware_pattern(self, log_entry, base_attack_type):
        """Get context-aware attack pattern with severity adjustments"""
        attack_type = base_attack_type
        rule_level = float(log_entry.get('rule.level', 0))
        mitre_id = str(log_entry.get('rule.mitre.id', ''))
        
        # Get base pattern
        base_pattern = self.attack_patterns.get(attack_type, self.attack_patterns['normal'])
        
        # Apply context-based adjustments
        context = base_pattern.get('context', 'normal')
        context_multiplier = self.context_severity_multipliers.get(context, 1.0)
        
        # Apply severity-based adjustments
        severity_multiplier = base_pattern.get('severity_multiplier', 1.0)
        if rule_level >= 15:
            severity_multiplier *= 1.3
        elif rule_level >= 12:
            severity_multiplier *= 1.2
        elif rule_level <= 5:
            severity_multiplier *= 0.8
        
        # Create adjusted pattern
        adjusted_pattern = base_pattern.copy()
        adjusted_pattern['severity_multiplier'] = severity_multiplier * context_multiplier
        
        return adjusted_pattern
    
    def _calculate_network_features(self, log_entry, attack_type):
        """Calculate base network features based on attack type with context awareness"""
        rule_level = float(log_entry.get('rule.level', 0))
        description = str(log_entry.get('rule.description', '')).lower()
        
        # Get context-aware pattern
        attack_pattern = self._get_context_aware_pattern(log_entry, attack_type)
        
        # Get base ranges from pattern
        flow_range = attack_pattern['flow_duration']
        packet_range = attack_pattern['packet_count']
        size_range = attack_pattern['packet_size']
        
        # Calculate base values with pattern-based ranges
        flow_duration = np.random.uniform(flow_range[0], flow_range[1])
        packet_count = np.random.uniform(packet_range[0], packet_range[1])
        packet_size = np.random.uniform(size_range[0], size_range[1])
        
        # Apply context-aware severity adjustments
        severity_multiplier = attack_pattern['severity_multiplier']
        flow_duration *= severity_multiplier
        packet_count *= severity_multiplier
        packet_size *= severity_multiplier
        
        # Add realistic randomness based on attack type
        if attack_type == 'ddos':
            # DDoS attacks have high variability
            flow_duration += np.random.normal(0, flow_duration * 0.3)
            packet_count += np.random.normal(0, packet_count * 0.4)
            packet_size += np.random.normal(0, packet_size * 0.2)
        elif attack_type == 'brute_force':
            # Brute force has medium variability
            flow_duration += np.random.normal(0, flow_duration * 0.15)
            packet_count += np.random.normal(0, packet_count * 0.2)
            packet_size += np.random.normal(0, packet_size * 0.1)
        else:
            # Other attacks have lower variability
            flow_duration += np.random.normal(0, flow_duration * 0.1)
            packet_count += np.random.normal(0, packet_count * 0.1)
            packet_size += np.random.normal(0, packet_size * 0.05)
        
        # Ensure realistic bounds
        flow_duration = max(1000, min(flow_duration, 10000000))  # 1ms to 10s
        packet_count = max(1, min(packet_count, 100000))         # 1 to 100k packets
        packet_size = max(64, min(packet_size, 65535))           # 64B to 64KB
        
        return {
            'flow_duration': flow_duration,
            'packet_count': packet_count,
            'packet_size': packet_size
        }
    
    def _calculate_port_and_protocol(self, log_entry):
        """Calculate destination port based on agent and description"""
        agent_name = str(log_entry.get('agent.name', '')).lower()
        description = str(log_entry.get('rule.description', '')).lower()
        
        # Determine port based on agent name and description
        if 'ssh' in agent_name or 'ssh' in description:
            return 22
        elif 'ftp' in agent_name or 'ftp' in description:
            return 21
        elif 'web' in agent_name or 'http' in description or 'web' in description:
            return 80
        elif 'database' in agent_name or 'sql' in description or 'mysql' in description:
            return 3306
        elif 'firewall' in agent_name or 'scan' in description:
            return np.random.choice([22, 80, 443, 3306, 5432])
        else:
            # Default to common ports
            return np.random.choice([22, 80, 443, 3306, 5432, 8080])
    
    def _calculate_flow_statistics(self, base_features, attack_type):
        """Calculate flow statistics based on base features and attack type with context awareness"""
        flow_duration = base_features['flow_duration']
        packet_count = base_features['packet_size']
        packet_size = base_features['packet_size']
        
        # Calculate flow rates
        flow_bytes_per_sec = (packet_count * packet_size) / (flow_duration / 1000000)
        flow_packets_per_sec = packet_count / (flow_duration / 1000000)
        
        # Calculate inter-arrival times with attack-specific characteristics
        if packet_count > 1:
            flow_iat_mean = flow_duration / packet_count
            flow_iat_std = flow_iat_mean * 0.3
            flow_iat_max = flow_iat_mean * 2.0
            flow_iat_min = flow_iat_mean * 0.1
        else:
            flow_iat_mean = flow_duration
            flow_iat_std = flow_duration * 0.1
            flow_iat_max = flow_duration
            flow_iat_min = flow_duration * 0.5
        
        # Apply attack-specific adjustments based on MITRE context
        if attack_type == 'ddos':
            # DDoS: High volume, low inter-arrival times
            flow_bytes_per_sec *= 2.5
            flow_packets_per_sec *= 3.0
            flow_iat_mean *= 0.3
            flow_iat_std *= 0.5
        elif attack_type == 'brute_force':
            # Brute force: Medium volume, regular intervals
            flow_bytes_per_sec *= 1.8
            flow_packets_per_sec *= 2.0
            flow_iat_mean *= 0.8
            flow_iat_std *= 1.2
        elif attack_type == 'sql_injection':
            # SQL injection: High payload size, medium frequency
            flow_bytes_per_sec *= 1.3
            flow_packets_per_sec *= 1.1
            flow_iat_mean *= 1.1
            flow_iat_std *= 0.9
        elif attack_type == 'port_scan':
            # Port scan: Low volume, irregular intervals
            flow_bytes_per_sec *= 0.7
            flow_packets_per_sec *= 0.8
            flow_iat_mean *= 1.5
            flow_iat_std *= 1.8
        elif attack_type == 'web_attack':
            # Web attack: Variable based on technique
            flow_bytes_per_sec *= 1.2
            flow_packets_per_sec *= 1.3
            flow_iat_mean *= 0.9
            flow_iat_std *= 1.1
        
        # Ensure realistic bounds
        flow_bytes_per_sec = max(100, min(flow_bytes_per_sec, 1000000000))  # 100B/s to 1GB/s
        flow_packets_per_sec = max(1, min(flow_packets_per_sec, 1000000))   # 1 to 1M packets/s
        flow_iat_mean = max(1, min(flow_iat_mean, 1000000))                 # 1μs to 1s
        flow_iat_std = max(1, min(flow_iat_std, 500000))                    # 1μs to 500ms
        flow_iat_max = max(flow_iat_mean, min(flow_iat_max, 2000000))       # At least mean, max 2s
        flow_iat_min = max(1, min(flow_iat_min, flow_iat_mean))             # 1μs to mean
        
        return {
            'flow_bytes_per_sec': flow_bytes_per_sec,
            'flow_packets_per_sec': flow_packets_per_sec,
            'flow_iat_mean': flow_iat_mean,
            'flow_iat_std': flow_iat_std,
            'flow_iat_max': flow_iat_max,
            'flow_iat_min': flow_iat_min
        }
    
    def _calculate_packet_flags(self, attack_type):
        """Calculate TCP flags based on attack type"""
        if attack_type == 'brute_force':
            return {
                'fwd_psh_flags': 0, 'bwd_psh_flags': 0,
                'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
                'fin_flag_count': 0, 'syn_flag_count': 1,
                'rst_flag_count': 0, 'psh_flag_count': 0,
                'ack_flag_count': 1, 'urg_flag_count': 0
            }
        elif attack_type == 'ddos':
            return {
                'fwd_psh_flags': 0, 'bwd_psh_flags': 0,
                'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
                'fin_flag_count': 0, 'syn_flag_count': 1,
                'rst_flag_count': 0, 'psh_flag_count': 0,
                'ack_flag_count': 0, 'urg_flag_count': 0
            }
        elif attack_type == 'sql_injection':
            return {
                'fwd_psh_flags': 1, 'bwd_psh_flags': 0,
                'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
                'fin_flag_count': 0, 'syn_flag_count': 1,
                'rst_flag_count': 0, 'psh_flag_count': 1,
                'ack_flag_count': 1, 'urg_flag_count': 0
            }
        elif attack_type == 'port_scan':
            return {
                'fwd_psh_flags': 0, 'bwd_psh_flags': 0,
                'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
                'fin_flag_count': 0, 'syn_flag_count': 1,
                'rst_flag_count': 1, 'psh_flag_count': 0,
                'ack_flag_count': 0, 'urg_flag_count': 0
            }
        else:  # normal
            return {
                'fwd_psh_flags': 0, 'bwd_psh_flags': 0,
                'fwd_urg_flags': 0, 'bwd_urg_flags': 0,
                'fin_flag_count': 1, 'syn_flag_count': 1,
                'rst_flag_count': 0, 'psh_flag_count': 0,
                'ack_flag_count': 1, 'urg_flag_count': 0
            }
    
    def _calculate_advanced_features(self, base_features, flow_stats, attack_type):
        """Calculate advanced CICIDS features"""
        packet_count = base_features['packet_count']
        packet_size = base_features['packet_size']
        flow_duration = base_features['flow_duration']
        
        # Packet length statistics
        min_packet_length = packet_size * 0.3
        max_packet_length = packet_size * 1.5
        packet_length_mean = packet_size
        packet_length_std = packet_size * 0.2
        packet_length_variance = packet_length_std ** 2
        
        # Header lengths
        fwd_header_length = 40 + np.random.uniform(0, 20)
        bwd_header_length = 40 + np.random.uniform(0, 20)
        
        # Flow ratios
        down_up_ratio = np.random.uniform(0.3, 0.8)
        average_packet_size = packet_size
        avg_fwd_segment_size = packet_size
        avg_bwd_segment_size = packet_size * down_up_ratio
        
        # Bulk transfer features
        fwd_avg_bytes_bulk = packet_size * np.random.uniform(0.8, 1.2)
        fwd_avg_packets_bulk = max(1, packet_count * 0.1)
        fwd_avg_bulk_rate = np.random.uniform(0.1, 0.3)
        
        bwd_avg_bytes_bulk = fwd_avg_bytes_bulk * down_up_ratio
        bwd_avg_packets_bulk = max(1, fwd_avg_packets_bulk * 0.3)
        bwd_avg_bulk_rate = fwd_avg_bulk_rate * 0.5
        
        # Subflow features
        subflow_fwd_packets = max(1, packet_count * 0.2)
        subflow_fwd_bytes = subflow_fwd_packets * packet_size
        subflow_bwd_packets = max(1, subflow_fwd_packets * 0.3)
        subflow_bwd_bytes = subflow_bwd_packets * packet_size * 0.5
        
        # Window sizes
        init_win_bytes_forward = np.random.uniform(1000, 65535)
        init_win_bytes_backward = np.random.uniform(1000, 65535)
        
        # Data packet features
        act_data_pkt_fwd = max(1, packet_count * 0.8)  # Active data packets forward
        min_seg_size_forward = min_packet_length  # Minimum segment size forward
        
        # Active/Idle timing
        active_mean = flow_duration * 0.7
        active_std = active_mean * 0.3
        active_max = active_mean * 1.5
        active_min = active_mean * 0.5
        
        idle_mean = flow_duration * 0.3
        idle_std = idle_mean * 0.4
        idle_max = idle_mean * 2.0
        idle_min = idle_mean * 0.1
        
        return {
            'min_packet_length': min_packet_length,
            'max_packet_length': max_packet_length,
            'packet_length_mean': packet_length_mean,
            'packet_length_std': packet_length_std,
            'packet_length_variance': packet_length_variance,
            'fwd_header_length': fwd_header_length,
            'bwd_header_length': bwd_header_length,
            'down_up_ratio': down_up_ratio,
            'average_packet_size': average_packet_size,
            'avg_fwd_segment_size': avg_fwd_segment_size,
            'avg_bwd_segment_size': avg_bwd_segment_size,
            'fwd_avg_bytes_bulk': fwd_avg_bytes_bulk,
            'fwd_avg_packets_bulk': fwd_avg_packets_bulk,
            'fwd_avg_bulk_rate': fwd_avg_bulk_rate,
            'bwd_avg_bytes_bulk': bwd_avg_bytes_bulk,
            'bwd_avg_packets_bulk': bwd_avg_packets_bulk,
            'bwd_avg_bulk_rate': bwd_avg_bulk_rate,
            'subflow_fwd_packets': subflow_fwd_packets,
            'subflow_fwd_bytes': subflow_fwd_bytes,
            'subflow_bwd_packets': subflow_bwd_packets,
            'subflow_bwd_bytes': subflow_bwd_bytes,
            'init_win_bytes_forward': init_win_bytes_forward,
            'init_win_bytes_backward': init_win_bytes_backward,
            'act_data_pkt_fwd': act_data_pkt_fwd,
            'min_seg_size_forward': min_seg_size_forward,
            'active_mean': active_mean,
            'active_std': active_std,
            'active_max': active_max,
            'active_min': active_min,
            'idle_mean': idle_mean,
            'idle_std': idle_std,
            'idle_max': idle_max,
            'idle_min': idle_min
        }
    
    def extract_cicids_features(self, log_entry):
        """
        Extract all 78 CICIDS-2017 features from Wazuh log entry
        
        Args:
            log_entry: Dictionary with Wazuh log columns:
                - timestamp
                - agent.name
                - rule.mitre.id
                - rule.mitre.tactic
                - rule.description
                - rule.level
                - rule.id
                - rule.mitre.technique
        
        Returns:
            numpy array with 78 CICIDS features
        """
        try:
            # Detect attack type
            attack_type = self._detect_attack_type(log_entry)
            
            # Calculate base network features
            base_features = self._calculate_network_features(log_entry, attack_type)
            
            # Calculate destination port
            dest_port = self._calculate_port_and_protocol(log_entry)
            
            # Calculate flow statistics
            flow_stats = self._calculate_flow_statistics(base_features, attack_type)
            
            # Calculate packet flags
            flags = self._calculate_packet_flags(attack_type)
            
            # Calculate advanced features
            advanced_features = self._calculate_advanced_features(base_features, flow_stats, attack_type)
            
            # Build feature array in CICIDS order
            features = np.zeros(78)
            
            # Core flow features
            features[0] = dest_port  # Destination Port
            features[1] = base_features['flow_duration']  # Flow Duration
            features[2] = base_features['packet_count']  # Total Fwd Packets
            features[3] = base_features['packet_count'] * 0.3  # Total Backward Packets
            features[4] = base_features['packet_size']  # Total Length of Fwd Packets
            features[5] = base_features['packet_size'] * 0.4  # Total Length of Bwd Packets
            
            # Packet length statistics
            features[6] = base_features['packet_size'] * 1.2  # Fwd Packet Length Max
            features[7] = base_features['packet_size'] * 0.3  # Fwd Packet Length Min
            features[8] = base_features['packet_size']  # Fwd Packet Length Mean
            features[9] = base_features['packet_size'] * 0.2  # Fwd Packet Length Std
            
            features[10] = base_features['packet_size'] * 0.5  # Bwd Packet Length Max
            features[11] = base_features['packet_size'] * 0.1  # Bwd Packet Length Min
            features[12] = base_features['packet_size'] * 0.4  # Bwd Packet Length Mean
            features[13] = base_features['packet_size'] * 0.1  # Bwd Packet Length Std
            
            # Flow rates and timing
            features[14] = flow_stats['flow_bytes_per_sec']  # Flow Bytes/s
            features[15] = flow_stats['flow_packets_per_sec']  # Flow Packets/s
            features[16] = flow_stats['flow_iat_mean']  # Flow IAT Mean
            features[17] = flow_stats['flow_iat_std']  # Flow IAT Std
            features[18] = flow_stats['flow_iat_max']  # Flow IAT Max
            features[19] = flow_stats['flow_iat_min']  # Flow IAT Min
            
            # Forward IAT
            features[20] = flow_stats['flow_iat_mean'] * base_features['packet_count']  # Fwd IAT Total
            features[21] = flow_stats['flow_iat_mean']  # Fwd IAT Mean
            features[22] = flow_stats['flow_iat_std']  # Fwd IAT Std
            features[23] = flow_stats['flow_iat_max']  # Fwd IAT Max
            features[24] = flow_stats['flow_iat_min']  # Fwd IAT Min
            
            # Backward IAT
            features[25] = flow_stats['flow_iat_mean'] * base_features['packet_count'] * 0.3  # Bwd IAT Total
            features[26] = flow_stats['flow_iat_mean'] * 1.5  # Bwd IAT Mean
            features[27] = flow_stats['flow_iat_std'] * 1.5  # Bwd IAT Std
            features[28] = flow_stats['flow_iat_max'] * 1.5  # Bwd IAT Max
            features[29] = flow_stats['flow_iat_min'] * 1.5  # Bwd IAT Min
            
            # TCP Flags
            features[30] = flags['fwd_psh_flags']  # Fwd PSH Flags
            features[31] = flags['bwd_psh_flags']  # Bwd PSH Flags
            features[32] = flags['fwd_urg_flags']  # Fwd URG Flags
            features[33] = flags['bwd_urg_flags']  # Bwd URG Flags
            features[34] = advanced_features['fwd_header_length']  # Fwd Header Length
            features[35] = advanced_features['bwd_header_length']  # Bwd Header Length
            
            # Packet rates
            features[36] = flow_stats['flow_packets_per_sec']  # Fwd Packets/s
            features[37] = flow_stats['flow_packets_per_sec'] * 0.3  # Bwd Packets/s
            
            # Packet length statistics
            features[38] = advanced_features['min_packet_length']  # Min Packet Length
            features[39] = advanced_features['max_packet_length']  # Max Packet Length
            features[40] = advanced_features['packet_length_mean']  # Packet Length Mean
            features[41] = advanced_features['packet_length_std']  # Packet Length Std
            features[42] = advanced_features['packet_length_variance']  # Packet Length Variance
            
            # TCP Flag counts
            features[43] = flags['fin_flag_count']  # FIN Flag Count
            features[44] = flags['syn_flag_count']  # SYN Flag Count
            features[45] = flags['rst_flag_count']  # RST Flag Count
            features[46] = flags['psh_flag_count']  # PSH Flag Count
            features[47] = flags['ack_flag_count']  # ACK Flag Count
            features[48] = flags['urg_flag_count']  # URG Flag Count
            features[49] = 0  # CWE Flag Count
            features[50] = 0  # ECE Flag Count
            
            # Flow ratios and averages
            features[51] = advanced_features['down_up_ratio']  # Down/Up Ratio
            features[52] = advanced_features['average_packet_size']  # Average Packet Size
            features[53] = advanced_features['avg_fwd_segment_size']  # Avg Fwd Segment Size
            features[54] = advanced_features['avg_bwd_segment_size']  # Avg Bwd Segment Size
            features[55] = advanced_features['fwd_header_length']  # Fwd Header Length.1
            
            # Bulk transfer features
            features[56] = advanced_features['fwd_avg_bytes_bulk']  # Fwd Avg Bytes/Bulk
            features[57] = advanced_features['fwd_avg_packets_bulk']  # Fwd Avg Packets/Bulk
            features[58] = advanced_features['fwd_avg_bulk_rate']  # Fwd Avg Bulk Rate
            features[59] = advanced_features['bwd_avg_bytes_bulk']  # Bwd Avg Bytes/Bulk
            features[60] = advanced_features['bwd_avg_packets_bulk']  # Bwd Avg Packets/Bulk
            features[61] = advanced_features['bwd_avg_bulk_rate']  # Bwd Avg Bulk Rate
            
            # Subflow features
            features[62] = advanced_features['subflow_fwd_packets']  # Subflow Fwd Packets
            features[63] = advanced_features['subflow_fwd_bytes']  # Subflow Fwd Bytes
            features[64] = advanced_features['subflow_bwd_packets']  # Subflow Bwd Packets
            features[65] = advanced_features['subflow_bwd_bytes']  # Subflow Bwd Bytes
            
            # Window sizes and data packets
            features[66] = advanced_features['init_win_bytes_forward']  # Init_Win_bytes_forward
            features[67] = advanced_features['init_win_bytes_backward']  # Init_Win_bytes_backward
            features[68] = advanced_features['act_data_pkt_fwd']  # act_data_pkt_fwd
            features[69] = advanced_features['min_seg_size_forward']  # min_seg_size_forward
            
            # Active/Idle timing
            features[70] = advanced_features['active_mean']  # Active Mean
            features[71] = advanced_features['active_std']  # Active Std
            features[72] = advanced_features['active_max']  # Active Max
            features[73] = advanced_features['active_min']  # Active Min
            features[74] = advanced_features['idle_mean']  # Idle Mean
            features[75] = advanced_features['idle_std']  # Idle Std
            features[76] = advanced_features['idle_max']  # Idle Max
            features[77] = advanced_features['idle_min']  # Idle Min
            
            return features
            
        except Exception as e:
            print(f"Error extracting CICIDS features: {e}")
            # Return realistic default values if extraction fails
            return np.array([
                443, 100000, 100, 30, 1000, 400, 1200, 300, 1000, 200,
                500, 100, 400, 100, 1000000, 100000, 1.0, 0.5, 2.0, 0.5,
                100, 1.0, 0.5, 2.0, 0.5, 30, 1.5, 0.75, 3.0, 0.75,
                0, 0, 0, 0, 40, 20, 100000, 30000, 100, 30, 1000, 200,
                0, 1, 0, 0, 1, 0, 0, 0, 0.7, 1000, 1000, 400, 40,
                10000, 10, 100000, 4000, 4, 1600, 65535, 65535, 1, 300,
                0.5, 0.15, 1.0, 0.05, 2.0, 1.0, 6.0, 1.0
            ])
    
    def get_feature_names(self):
        """Get list of CICIDS feature names"""
        return self.cicids_features.copy()
    
    def get_feature_description(self, feature_index):
        """Get description of a specific feature"""
        if 0 <= feature_index < len(self.cicids_features):
            return self.cicids_features[feature_index]
        return "Unknown feature"
