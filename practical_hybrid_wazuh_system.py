# -*- coding: utf-8 -*-
"""
Practical Hybrid Wazuh Intrusion Detection System
Works with actual Wazuh log columns and provides simple interface for real-world usage.
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re
import json

class PracticalHybridWazuhSystem:
    def __init__(self):
        """Initialize the hybrid system with both models"""
        self.models = self._load_models()
        self.wazuh_feature_columns = [
            'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 
            'is_night', 'is_morning', 'is_afternoon', 'is_evening', 'agent_count', 
            'unique_agents', 'rule_level_numeric', 'rule_id_numeric', 'mitre_technique_count', 
            'has_mitre_technique', 'agent_name_encoded', 'agent_type_encoded', 'tactic_encoded', 
            'severity_high', 'severity_medium', 'severity_low', 'keyword_attack', 'keyword_brute', 
            'keyword_force', 'keyword_password', 'keyword_login', 'keyword_failed', 'keyword_successful', 
            'keyword_suspicious', 'keyword_malware', 'keyword_virus', 'keyword_exploit', 'keyword_vulnerability', 
            'keyword_scan', 'keyword_port', 'keyword_connection', 'keyword_network', 'keyword_firewall', 
            'keyword_access', 'keyword_denied', 'keyword_authentication', 'keyword_authorization', 
            'keyword_session', 'keyword_timeout', 'keyword_error', 'keyword_ssh', 'keyword_web', 
            'keyword_database', 'keyword_admin', 'keyword_privilege', 'keyword_escalation', 
            'keyword_container', 'keyword_docker', 'keyword_kubernetes', 'keyword_process', 
            'keyword_injection', 'keyword_file', 'keyword_system', 'keyword_permission', 
            'keyword_group', 'keyword_domain', 'keyword_service'
        ]
    
    def _load_models(self):
        """Load both Wazuh and CICIDS-2017 models"""
        try:
            # Load Wazuh model components
            wazuh_model = joblib.load('improved_wazuh_fine_tuned_model.joblib')
            wazuh_scaler = joblib.load('improved_wazuh_fine_tuned_scaler.joblib')
            wazuh_encoder = joblib.load('improved_wazuh_fine_tuned_encoder.joblib')
            wazuh_agent_encoder = joblib.load('improved_wazuh_agent_encoder.joblib')
            wazuh_agent_type_encoder = joblib.load('improved_wazuh_agent_type_encoder.joblib')
            wazuh_tactic_encoder = joblib.load('improved_wazuh_tactic_encoder.joblib')
            wazuh_feature_selector = joblib.load('improved_wazuh_feature_selector.joblib')
            
            # Load CICIDS-2017 model components
            cicids_model = joblib.load('multiclass_model_gradient_boosting.joblib')
            cicids_scaler = joblib.load('multiclass_scaler_gradient_boosting.joblib')
            cicids_encoder = joblib.load('multiclass_encoder_gradient_boosting.joblib')
            
            return {
                'wazuh': {
                    'model': wazuh_model,
                    'scaler': wazuh_scaler,
                    'encoder': wazuh_encoder,
                    'agent_encoder': wazuh_agent_encoder,
                    'agent_type_encoder': wazuh_agent_type_encoder,
                    'tactic_encoder': wazuh_tactic_encoder,
                    'feature_selector': wazuh_feature_selector
                },
                'cicids': {
                    'model': cicids_model,
                    'scaler': cicids_scaler,
                    'encoder': cicids_encoder
                }
            }
        except Exception as e:
            print(f"Error loading models: {e}")
            return None
    
    def _extract_wazuh_features(self, log_entry):
        """Extract features from Wazuh log entry"""
        features = np.zeros(len(self.wazuh_feature_columns))
        
        # Time-based features
        try:
            timestamp = pd.to_datetime(log_entry['timestamp'], errors='coerce')
            features[self.wazuh_feature_columns.index('hour')] = timestamp.hour if pd.notna(timestamp) else 0
            features[self.wazuh_feature_columns.index('day_of_week')] = timestamp.dayofweek if pd.notna(timestamp) else 0
            features[self.wazuh_feature_columns.index('month')] = timestamp.month if pd.notna(timestamp) else 0
            features[self.wazuh_feature_columns.index('is_weekend')] = 1 if timestamp.dayofweek in [5, 6] else 0
            features[self.wazuh_feature_columns.index('is_business_hour')] = 1 if 9 <= timestamp.hour <= 17 else 0
            features[self.wazuh_feature_columns.index('is_night')] = 1 if timestamp.hour >= 22 or timestamp.hour <= 6 else 0
            features[self.wazuh_feature_columns.index('is_morning')] = 1 if 6 <= timestamp.hour <= 12 else 0
            features[self.wazuh_feature_columns.index('is_afternoon')] = 1 if 12 <= timestamp.hour <= 18 else 0
            features[self.wazuh_feature_columns.index('is_evening')] = 1 if 18 <= timestamp.hour <= 22 else 0
        except:
            pass
        
        # Agent-based features
        features[self.wazuh_feature_columns.index('agent_count')] = 1
        features[self.wazuh_feature_columns.index('unique_agents')] = 1
        
        # Rule-based features
        try:
            rule_level = float(log_entry.get('rule.level', 0))
            features[self.wazuh_feature_columns.index('rule_level_numeric')] = rule_level
            features[self.wazuh_feature_columns.index('rule_id_numeric')] = float(log_entry.get('rule.id', 0))
            
            # Severity features
            features[self.wazuh_feature_columns.index('severity_high')] = 1 if rule_level >= 10 else 0
            features[self.wazuh_feature_columns.index('severity_medium')] = 1 if 7 <= rule_level < 10 else 0
            features[self.wazuh_feature_columns.index('severity_low')] = 1 if rule_level < 7 else 0
        except:
            pass
        
        # MITRE ATT&CK features
        technique_str = str(log_entry.get('rule.mitre.technique', ''))
        features[self.wazuh_feature_columns.index('mitre_technique_count')] = technique_str.count('[')
        features[self.wazuh_feature_columns.index('has_mitre_technique')] = 1 if technique_str and technique_str != 'nan' else 0
        
        # Agent encoding
        try:
            agent_name = log_entry.get('agent.name', 'unknown')
            features[self.wazuh_feature_columns.index('agent_name_encoded')] = self.models['wazuh']['agent_encoder'].transform([agent_name])[0]
            
            # Agent type classification
            agent_lower = agent_name.lower()
            if 'server' in agent_lower:
                agent_type = 'server'
            elif 'workstation' in agent_lower:
                agent_type = 'workstation'
            elif 'k8s' in agent_lower or 'kubernetes' in agent_lower:
                agent_type = 'kubernetes'
            elif 'docker' in agent_lower:
                agent_type = 'docker'
            elif 'wazuh' in agent_lower:
                agent_type = 'wazuh_agent'
            else:
                agent_type = 'other'
            
            features[self.wazuh_feature_columns.index('agent_type_encoded')] = self.models['wazuh']['agent_type_encoder'].transform([agent_type])[0]
        except:
            features[self.wazuh_feature_columns.index('agent_name_encoded')] = 0
            features[self.wazuh_feature_columns.index('agent_type_encoded')] = 0
        
        # Tactic encoding
        try:
            tactic = log_entry.get('rule.mitre.tactic', 'unknown')
            features[self.wazuh_feature_columns.index('tactic_encoded')] = self.models['wazuh']['tactic_encoder'].transform([tactic])[0]
        except:
            features[self.wazuh_feature_columns.index('tactic_encoded')] = 0
        
        # Keyword features
        description = str(log_entry.get('rule.description', '')).lower()
        description = re.sub(r'[^\w\s]', '', description)
        
        security_keywords = [
            'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
            'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
            'port', 'connection', 'network', 'firewall', 'access', 'denied',
            'authentication', 'authorization', 'session', 'timeout', 'error',
            'ssh', 'web', 'database', 'admin', 'privilege', 'escalation',
            'container', 'docker', 'kubernetes', 'process', 'injection',
            'file', 'system', 'permission', 'group', 'domain', 'service'
        ]
        
        for keyword in security_keywords:
            if f'keyword_{keyword}' in self.wazuh_feature_columns:
                features[self.wazuh_feature_columns.index(f'keyword_{keyword}')] = 1 if keyword in description else 0
        
        return features
    
    def _extract_cicids_features(self, log_entry):
        """Extract features compatible with CICIDS-2017 model"""
        features = np.zeros(78)
        
        try:
            # Map timestamp to time-based features
            timestamp = pd.to_datetime(log_entry['timestamp'], errors='coerce')
            if pd.notna(timestamp):
                features[0] = timestamp.hour / 24.0
                features[1] = timestamp.dayofweek / 7.0
            
            # Map rule level and MITRE techniques to flow characteristics
            rule_level = float(log_entry.get('rule.level', 0))
            technique_str = str(log_entry.get('rule.mitre.technique', '')).lower()
            description = str(log_entry.get('rule.description', '')).lower()
            agent_name = log_entry.get('agent.name', '').lower()
            
            # Enhanced attack pattern detection with more specific patterns
            is_attack = rule_level >= 7  # Consider high severity as potential attack
            is_brute_force = 'brute force' in technique_str or 'brute' in description
            is_ddos = any(keyword in description for keyword in ['ddos', 'denial', 'volume', 'multiple ips', 'high volume'])
            is_sql_injection = any(keyword in description for keyword in ['sql', 'injection', 'database'])
            is_ftp_attack = 'ftp' in description and ('failed' in description or 'attempt' in description)
            is_ssh_attack = 'ssh' in description and ('failed' in description or 'attempt' in description)
            is_web_attack = any(keyword in description for keyword in ['web', 'http', 'form', 'login'])
            is_port_scan = any(keyword in description for keyword in ['scan', 'port', 'nmap', 'reconnaissance'])
            is_bot_activity = any(keyword in description for keyword in ['bot', 'automated', 'repetitive'])
            is_infiltration = any(keyword in description for keyword in ['infiltration', 'unauthorized', 'breach'])
            is_heartbleed = 'heartbleed' in description or 'ssl' in description
            
            # Flow duration based on severity and attack type
            if is_ddos:
                features[2] = 2000000  # Very long flow duration for DDoS
            elif is_port_scan:
                features[2] = 1500000  # Long flow duration for scanning
            elif rule_level >= 15:  # Critical
                features[2] = 1000000  # Long flow duration for critical attacks
            elif rule_level >= 10:  # High
                features[2] = 500000   # Medium flow duration for high severity
            else:
                features[2] = 100000   # Short flow duration for low severity
            
            # Total Fwd packets based on attack type
            if is_ddos:
                features[3] = 15000  # Very high packet count for DDoS
            elif is_port_scan:
                features[3] = 8000   # High packet count for scanning
            elif is_brute_force:
                features[3] = 2000   # High packet count for brute force
            elif is_sql_injection:
                features[3] = 800    # Medium packet count for web attacks
            elif is_web_attack:
                features[3] = 600    # Medium packet count for web attacks
            else:
                features[3] = 100    # Low packet count for normal traffic
            
            # Total Backward packets (usually fewer than forward)
            features[4] = features[3] * 0.3
            
            # Total Length of Fwd packets based on agent type and attack
            if is_ddos:
                features[5] = 12000  # Large packets for DDoS
            elif 'database' in agent_name or is_sql_injection:
                features[5] = 8000   # Large packets for database attacks
            elif 'web' in agent_name or is_web_attack:
                features[5] = 3000   # Medium packets for web attacks
            elif 'server' in agent_name:
                features[5] = 2000   # Medium packets for servers
            else:
                features[5] = 1000   # Default packet size
            
            # Total Length of Bwd packets
            features[6] = features[5] * 0.4
            
            # Fwd packet length statistics based on attack type
            if is_ddos:
                features[7] = 0.3    # Fwd packet length max (smaller packets for DDoS)
                features[8] = 0.02   # Fwd packet length min
                features[9] = 0.1    # Fwd packet length mean
            elif is_port_scan:
                features[7] = 0.4    # Fwd packet length max
                features[8] = 0.05   # Fwd packet length min
                features[9] = 0.15   # Fwd packet length mean
            elif is_brute_force:
                features[7] = 0.9    # Fwd packet length max
                features[8] = 0.1    # Fwd packet length min
                features[9] = 0.5    # Fwd packet length mean
            elif is_sql_injection:
                features[7] = 0.8    # Fwd packet length max
                features[8] = 0.2    # Fwd packet length min
                features[9] = 0.6    # Fwd packet length mean
            else:
                features[7] = 0.6    # Fwd packet length max
                features[8] = 0.2    # Fwd packet length min
                features[9] = 0.4    # Fwd packet length mean
            
            # Map description keywords to flow characteristics
            if is_ssh_attack:
                features[10] = 22    # Destination port
                features[11] = 0.9   # Flow bytes/s
            elif is_ftp_attack:
                features[10] = 21    # Destination port
                features[11] = 0.8   # Flow bytes/s
            elif is_web_attack or is_sql_injection:
                features[10] = 80    # Destination port
                features[11] = 0.7   # Flow bytes/s
            elif is_ddos:
                features[10] = 80    # Destination port (usually HTTP)
                features[11] = 0.95  # Very high flow rate
            elif is_port_scan:
                features[10] = 443   # Default port
                features[11] = 0.6   # Medium flow rate
            else:
                features[10] = 443   # Default HTTPS port
                features[11] = 0.5   # Default flow rate
            
            # Flow packets/s based on attack type
            if is_ddos:
                features[12] = 0.98  # Very high packet rate for DoS
            elif is_port_scan:
                features[12] = 0.85  # High packet rate for scanning
            elif is_brute_force:
                features[12] = 0.8   # High packet rate for brute force
            elif is_sql_injection:
                features[12] = 0.5   # Medium packet rate for web attacks
            else:
                features[12] = 0.3   # Low packet rate for normal traffic
            
            # Flow IAT (Inter-Arrival Time) statistics
            if is_ddos:
                features[13] = 0.02  # Very low IAT mean (very fast arrival)
                features[14] = 0.05  # Very low IAT std (very consistent timing)
            elif is_port_scan:
                features[13] = 0.05  # Very low IAT mean
                features[14] = 0.1   # Very low IAT std
            elif rule_level >= 15:  # Critical attacks
                features[13] = 0.1   # Low IAT mean (fast arrival)
                features[14] = 0.2   # Low IAT std (consistent timing)
            elif rule_level >= 10:  # High severity
                features[13] = 0.3   # Medium IAT mean
                features[14] = 0.4   # Medium IAT std
            else:
                features[13] = 0.6   # High IAT mean (slow arrival)
                features[14] = 0.5   # High IAT std (variable timing)
            
            # Enhanced features for specific attack types
            if is_ddos:
                # DDoS specific characteristics
                features[15] = 0.02  # Fwd IAT min
                features[16] = 0.05  # Fwd IAT max
                features[17] = 0.03  # Fwd IAT std
                features[18] = 0.02  # Bwd IAT min
                features[19] = 0.05  # Bwd IAT max
                features[20] = 0.03  # Bwd IAT std
            elif is_port_scan:
                # Port scan specific characteristics
                features[15] = 0.05  # Fwd IAT min
                features[16] = 0.1   # Fwd IAT max
                features[17] = 0.08  # Fwd IAT std
                features[18] = 0.1   # Bwd IAT min
                features[19] = 0.2   # Bwd IAT max
                features[20] = 0.15  # Bwd IAT std
            elif is_sql_injection:
                # SQL injection specific characteristics
                features[15] = 0.2   # Fwd IAT min
                features[16] = 0.4   # Fwd IAT max
                features[17] = 0.3   # Fwd IAT std
                features[18] = 0.3   # Bwd IAT min
                features[19] = 0.6   # Bwd IAT max
                features[20] = 0.45  # Bwd IAT std
            else:
                # Default IAT values
                features[15] = 0.1   # Fwd IAT min
                features[16] = 0.3   # Fwd IAT max
                features[17] = 0.2   # Fwd IAT std
                features[18] = 0.2   # Bwd IAT min
                features[19] = 0.4   # Bwd IAT max
                features[20] = 0.3   # Bwd IAT std
            
            # Fill remaining features with calculated values
            for i in range(21, 78):
                if i < 36:
                    features[i] = features[i-21] * 0.1  # Min values
                elif i < 51:
                    features[i] = features[i-36] * 2.0  # Max values
                elif i < 66:
                    features[i] = features[i-51] * 0.2  # Std values
                else:
                    features[i] = features[i-66]  # Copy base values
            
        except Exception as e:
            # If extraction fails, use realistic default values
            features = np.array([
                0.5, 0.5, 100000, 100, 30, 1000, 400, 0.6, 0.2, 0.4, 443, 0.5, 0.3, 0.6, 0.5,
                0.06, 1.2, 0.5, 0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000,
                100, 10, 200, 20, 30, 3, 60, 6, 1000, 100, 2000, 200, 400, 40, 800, 80,
                0.6, 0.2, 0.4, 0.13, 0.48, 0.16, 0.32, 0.11, 0.5, 0.3, 0.6, 0.5, 0.06, 1.2, 0.5,
                0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000, 100, 10, 200, 20, 30
            ])
        
        return features
    
    def predict_single_log(self, log_entry):
        """
        Predict attack type for a single Wazuh log entry
        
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
            Dictionary with prediction results
        """
        if self.models is None:
            return {"error": "Models not loaded"}
        
        try:
            # Get Wazuh prediction
            wazuh_features = self._extract_wazuh_features(log_entry)
            wazuh_features = wazuh_features.reshape(1, -1)
            wazuh_features_selected = self.models['wazuh']['feature_selector'].transform(wazuh_features)
            wazuh_features_scaled = self.models['wazuh']['scaler'].transform(wazuh_features_selected)
            
            wazuh_prediction = self.models['wazuh']['model'].predict(wazuh_features_scaled)
            wazuh_probabilities = self.models['wazuh']['model'].predict_proba(wazuh_features_scaled)
            
            wazuh_attack_type = self.models['wazuh']['encoder'].inverse_transform(wazuh_prediction)[0]
            wazuh_confidence = max(wazuh_probabilities[0])
            
            # Get CICIDS prediction
            cicids_features = self._extract_cicids_features(log_entry)
            cicids_features = cicids_features.reshape(1, -1)
            cicids_features_scaled = self.models['cicids']['scaler'].transform(cicids_features)
            
            cicids_prediction = self.models['cicids']['model'].predict(cicids_features_scaled)
            cicids_probabilities = self.models['cicids']['model'].predict_proba(cicids_features_scaled)
            
            cicids_attack_type = self.models['cicids']['encoder'].inverse_transform(cicids_prediction)[0]
            cicids_confidence = max(cicids_probabilities[0])
            
            # Determine final prediction based on attack characteristics
            technique_str = str(log_entry.get('rule.mitre.technique', '')).lower()
            description = str(log_entry.get('rule.description', '')).lower()
            rule_level = float(log_entry.get('rule.level', 0))
            
            # Adjust weights based on attack type
            if any(keyword in description.lower() for keyword in ['ddos', 'dos', 'bot', 'portscan', 'ftp', 'ssh']):
                wazuh_weight = 0.4
                cicids_weight = 0.6
            elif any(keyword in technique_str.lower() for keyword in ['brute force', 'credential', 'execution']):
                wazuh_weight = 0.7
                cicids_weight = 0.3
            elif rule_level >= 15:
                wazuh_weight = 0.4
                cicids_weight = 0.6
            else:
                wazuh_weight = 0.6
                cicids_weight = 0.4
            
            # Calculate adjusted weights
            adjusted_wazuh_weight = wazuh_weight * wazuh_confidence
            adjusted_cicids_weight = cicids_weight * cicids_confidence
            
            # Normalize weights
            total_weight = adjusted_wazuh_weight + adjusted_cicids_weight
            adjusted_wazuh_weight /= total_weight
            adjusted_cicids_weight /= total_weight
            
            # Enhanced decision logic that allows CICIDS attack types
            # Map Wazuh classes to CICIDS equivalents for better comparison
            wazuh_to_cicids_mapping = {
                'brute_force': ['SSH-Patator', 'FTP-Patator', 'Web Attack – Brute Force'],
                'privilege_escalation': ['Infiltration'],
                'account_manipulation': ['Infiltration'],
                'system_administration': ['BENIGN'],
                'suspicious_activity': ['PortScan', 'Bot', 'Infiltration']
            }
            
            # Get top CICIDS predictions
            cicids_probs_with_classes = list(zip(self.models['cicids']['encoder'].classes_, cicids_probabilities[0]))
            cicids_probs_with_classes.sort(key=lambda x: x[1], reverse=True)
            top_cicids_predictions = [class_name for class_name, prob in cicids_probs_with_classes[:3]]
            
            # Enhanced attack type detection from description and technique
            description_lower = description.lower()
            technique_lower = technique_str.lower()
            
            # Check for specific attack patterns that should use CICIDS model
            is_network_attack = any(keyword in description_lower for keyword in ['ddos', 'dos', 'denial', 'volume', 'multiple ips'])
            is_web_attack = any(keyword in description_lower for keyword in ['sql', 'injection', 'xss', 'cross-site', 'web', 'http'])
            is_scan_attack = any(keyword in description_lower for keyword in ['scan', 'port', 'nmap', 'reconnaissance'])
            is_bot_attack = any(keyword in description_lower for keyword in ['bot', 'automated', 'repetitive'])
            
            # Check if CICIDS prediction is more specific and relevant
            cicids_is_specific = cicids_attack_type not in ['BENIGN']
            wazuh_is_generic = wazuh_attack_type in ['suspicious_activity', 'system_administration']
            
            # Enhanced logic to use CICIDS attack types from top predictions
            cicids_has_attack_in_top = any(pred not in ['BENIGN'] for pred in top_cicids_predictions)
            cicids_attack_confidence = max([prob for class_name, prob in cicids_probs_with_classes if class_name != 'BENIGN'], default=0)
            
            # Determine final prediction with enhanced logic
            if is_network_attack and cicids_has_attack_in_top:
                # Network attacks should prefer CICIDS model
                best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                final_prediction = best_cicids_attack
                final_confidence = cicids_attack_confidence
                primary_model = 'CICIDS-2017 (Network Attack)'
            elif is_web_attack and cicids_has_attack_in_top:
                # Web attacks should prefer CICIDS model
                web_attack_types = ['Web Attack – Brute Force', 'Web Attack – Sql Injection', 'Web Attack – XSS']
                matching_web_attacks = [pred for pred in top_cicids_predictions if pred in web_attack_types]
                if matching_web_attacks:
                    best_web_attack = matching_web_attacks[0]
                    best_web_prob = next(prob for class_name, prob in cicids_probs_with_classes if class_name == best_web_attack)
                    final_prediction = best_web_attack
                    final_confidence = best_web_prob
                    primary_model = 'CICIDS-2017 (Web Attack)'
                else:
                    # Use best non-BENIGN CICIDS prediction
                    best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                    final_prediction = best_cicids_attack
                    final_confidence = cicids_attack_confidence
                    primary_model = 'CICIDS-2017 (Web Attack)'
            elif is_scan_attack and cicids_has_attack_in_top:
                # Port scanning should prefer CICIDS model
                if 'PortScan' in top_cicids_predictions:
                    portscan_prob = next(prob for class_name, prob in cicids_probs_with_classes if class_name == 'PortScan')
                    final_prediction = 'PortScan'
                    final_confidence = portscan_prob
                    primary_model = 'CICIDS-2017 (Port Scan)'
                else:
                    best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                    final_prediction = best_cicids_attack
                    final_confidence = cicids_attack_confidence
                    primary_model = 'CICIDS-2017 (Scan Attack)'
            elif adjusted_cicids_weight > adjusted_wazuh_weight * 1.5:  # Strong CICIDS preference
                # Use best non-BENIGN CICIDS prediction if available
                if cicids_has_attack_in_top and cicids_attack_confidence > 0.1:
                    best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                    final_prediction = best_cicids_attack
                    final_confidence = cicids_attack_confidence
                    primary_model = 'CICIDS-2017 (Top Prediction)'
                else:
                    final_prediction = cicids_attack_type
                    final_confidence = cicids_confidence
                    primary_model = 'CICIDS-2017'
            elif adjusted_wazuh_weight > adjusted_cicids_weight * 1.5:  # Strong Wazuh preference
                final_prediction = wazuh_attack_type
                final_confidence = wazuh_confidence
                primary_model = 'Wazuh Fine-tuned'
            else:
                # Close call - use enhanced logic
                if cicids_is_specific and wazuh_is_generic:
                    # Prefer specific CICIDS prediction over generic Wazuh
                    final_prediction = cicids_attack_type
                    final_confidence = cicids_confidence
                    primary_model = 'CICIDS-2017'
                elif cicids_attack_type == 'BENIGN' and wazuh_confidence > 0.8:
                    # If CICIDS says benign but Wazuh is confident about attack
                    final_prediction = wazuh_attack_type
                    final_confidence = wazuh_confidence
                    primary_model = 'Wazuh Fine-tuned'
                elif wazuh_attack_type in wazuh_to_cicids_mapping:
                    # Check if any CICIDS top prediction matches expected mapping
                    expected_cicids = wazuh_to_cicids_mapping[wazuh_attack_type]
                    matching_cicids = [pred for pred in top_cicids_predictions if pred in expected_cicids]
                    
                    if matching_cicids:
                        # Use the best matching CICIDS prediction
                        best_match = matching_cicids[0]
                        best_match_prob = next(prob for class_name, prob in cicids_probs_with_classes if class_name == best_match)
                        final_prediction = best_match
                        final_confidence = (wazuh_confidence + best_match_prob) / 2
                        primary_model = 'Hybrid Consensus'
                    else:
                        # Use confidence as tiebreaker
                        if wazuh_confidence > cicids_confidence:
                            final_prediction = wazuh_attack_type
                            final_confidence = wazuh_confidence
                            primary_model = 'Wazuh Fine-tuned'
                        else:
                            # Try to use best non-BENIGN CICIDS prediction
                            if cicids_has_attack_in_top and cicids_attack_confidence > 0.05:
                                best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                                final_prediction = best_cicids_attack
                                final_confidence = cicids_attack_confidence
                                primary_model = 'CICIDS-2017 (Top Prediction)'
                            else:
                                final_prediction = cicids_attack_type
                                final_confidence = cicids_confidence
                                primary_model = 'CICIDS-2017'
                else:
                    # Use confidence as tiebreaker
                    if wazuh_confidence > cicids_confidence:
                        final_prediction = wazuh_attack_type
                        final_confidence = wazuh_confidence
                        primary_model = 'Wazuh Fine-tuned'
                    else:
                        # Try to use best non-BENIGN CICIDS prediction
                        if cicids_has_attack_in_top and cicids_attack_confidence > 0.05:
                            best_cicids_attack = next(pred for pred in top_cicids_predictions if pred != 'BENIGN')
                            final_prediction = best_cicids_attack
                            final_confidence = cicids_attack_confidence
                            primary_model = 'CICIDS-2017 (Top Prediction)'
                        else:
                            final_prediction = cicids_attack_type
                            final_confidence = cicids_confidence
                            primary_model = 'CICIDS-2017'
            
            return {
                'final_prediction': final_prediction,
                'final_confidence': final_confidence,
                'primary_model': primary_model,
                'wazuh_prediction': {
                    'attack_type': wazuh_attack_type,
                    'confidence': wazuh_confidence,
                    'probabilities': wazuh_probabilities[0].tolist(),
                    'all_classes': self.models['wazuh']['encoder'].classes_.tolist()
                },
                'cicids_prediction': {
                    'attack_type': cicids_attack_type,
                    'confidence': cicids_confidence,
                    'probabilities': cicids_probabilities[0].tolist(),
                    'all_classes': self.models['cicids']['encoder'].classes_.tolist()
                },
                'wazuh_weight': adjusted_wazuh_weight,
                'cicids_weight': adjusted_cicids_weight
            }
            
        except Exception as e:
            return {"error": f"Prediction failed: {str(e)}"}
    
    def predict_batch(self, log_entries):
        """
        Predict attack types for multiple Wazuh log entries
        
        Args:
            log_entries: List of dictionaries with Wazuh log columns
        
        Returns:
            List of prediction results
        """
        results = []
        for log_entry in log_entries:
            result = self.predict_single_log(log_entry)
            results.append(result)
        return results

# Example usage
if __name__ == "__main__":
    # Initialize the system
    print("Initializing Practical Hybrid Wazuh System...")
    system = PracticalHybridWazuhSystem()
    
    if system.models is None:
        print("❌ Failed to load models!")
        exit(1)
    
    print("✅ System initialized successfully!")
    
    # Example log entries using your actual column structure
    test_logs = [
        {
            'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
            'agent.name': 'wazuh-agent',
            'rule.mitre.id': 'T1110',
            'rule.mitre.tactic': 'Credential Access',
            'rule.description': 'PAM: Multiple failed logins in a small period of time.',
            'rule.level': '10',
            'rule.id': '5551',
            'rule.mitre.technique': 'Brute Force'
        },
        {
            'timestamp': 'Aug 02, 2025 @ 12:24:00.000',
            'agent.name': 'debian',
            'rule.mitre.id': 'T1078',
            'rule.mitre.tactic': 'Persistence, Privilege Escalation, Defense Evasion',
            'rule.description': 'PAM: Login session opened.',
            'rule.level': '3',
            'rule.id': '5501',
            'rule.mitre.technique': 'Valid Accounts'
        },
        {
            'timestamp': 'Aug 02, 2025 @ 14:37:02.000',
            'agent.name': 'debian',
            'rule.mitre.id': 'T1609',
            'rule.mitre.tactic': 'Defense Evasion',
            'rule.description': 'PAM misconfiguration: cannot open shared object.',
            'rule.level': '4',
            'rule.id': '5553',
            'rule.mitre.technique': 'Container Administration Command'
        },
        {
            'timestamp': 'Aug 03, 2025 @ 15:30:00.000',
            'agent.name': 'web-server',
            'rule.mitre.id': 'T1499',
            'rule.mitre.tactic': 'Impact',
            'rule.description': 'High volume of HTTP requests detected from multiple IPs, potential DDoS attack.',
            'rule.level': '15',
            'rule.id': '7001',
            'rule.mitre.technique': 'Network Denial of Service'
        },
        {
            'timestamp': 'Aug 03, 2025 @ 22:15:00.000',
            'agent.name': 'ftp-server',
            'rule.mitre.id': 'T1110',
            'rule.mitre.tactic': 'Credential Access',
            'rule.description': 'Multiple failed FTP login attempts detected from IP 192.168.1.100.',
            'rule.level': '12',
            'rule.id': '7002',
            'rule.mitre.technique': 'Brute Force'
        },
        {
            'timestamp': 'Aug 04, 2025 @ 09:45:00.000',
            'agent.name': 'database-server',
            'rule.mitre.id': 'T1190',
            'rule.mitre.tactic': 'Initial Access',
            'rule.description': 'SQL injection attempt detected in login form.',
            'rule.level': '14',
            'rule.id': '7003',
            'rule.mitre.technique': 'Exploit Public-Facing Application'
        },
        {
            'timestamp': 'Aug 04, 2025 @ 11:20:00.000',
            'agent.name': 'network-monitor',
            'rule.mitre.id': 'T1046',
            'rule.mitre.tactic': 'Discovery',
            'rule.description': 'Port scanning activity detected from IP 10.0.0.50, scanning ports 20-1024.',
            'rule.level': '8',
            'rule.id': '7004',
            'rule.mitre.technique': 'Network Service Scanning'
        },
        {
            'timestamp': 'Aug 04, 2025 @ 14:10:00.000',
            'agent.name': 'web-server',
            'rule.mitre.id': 'T1190',
            'rule.mitre.tactic': 'Initial Access',
            'rule.description': 'Cross-site scripting (XSS) attempt detected in user input field.',
            'rule.level': '13',
            'rule.id': '7005',
            'rule.mitre.technique': 'Exploit Public-Facing Application'
        }
    ]
    
    print("\n" + "="*80)
    print("PRACTICAL HYBRID WAZUH INTRUSION DETECTION SYSTEM")
    print("="*80)
    
    for i, log_entry in enumerate(test_logs, 1):
        print(f"\n🔍 Testing Log Entry {i}:")
        print(f"   Description: {log_entry['rule.description']}")
        print(f"   Level: {log_entry['rule.level']}")
        print(f"   Technique: {log_entry['rule.mitre.technique']}")
        print("-" * 60)
        
        result = system.predict_single_log(log_entry)
        
        if 'error' in result:
            print(f"❌ Error: {result['error']}")
        else:
            print(f"🎯 Final Prediction: {result['final_prediction']}")
            print(f"📊 Confidence: {result['final_confidence']:.3f}")
            print(f"🤖 Primary Model: {result['primary_model']}")
            print(f"⚖️ Weights: Wazuh={result['wazuh_weight']:.3f}, CICIDS={result['cicids_weight']:.3f}")
            
            print(f"\n📋 Wazuh Model: {result['wazuh_prediction']['attack_type']} (Confidence: {result['wazuh_prediction']['confidence']:.3f})")
            print(f"📋 CICIDS Model: {result['cicids_prediction']['attack_type']} (Confidence: {result['cicids_prediction']['confidence']:.3f})")
        
        print("-" * 60)
    
    print("\n✅ Testing completed!")
