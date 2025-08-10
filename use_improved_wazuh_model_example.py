# -*- coding: utf-8 -*-
"""
Improved Fine-tuned Wazuh Intrusion Detection Model Usage Example
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re

def load_improved_wazuh_model():
    """Load the improved fine-tuned Wazuh model and components"""
    model = joblib.load('improved_wazuh_fine_tuned_model.joblib')
    scaler = joblib.load('improved_wazuh_fine_tuned_scaler.joblib')
    encoder = joblib.load('improved_wazuh_fine_tuned_encoder.joblib')
    agent_encoder = joblib.load('improved_wazuh_agent_encoder.joblib')
    agent_type_encoder = joblib.load('improved_wazuh_agent_type_encoder.joblib')
    tactic_encoder = joblib.load('improved_wazuh_tactic_encoder.joblib')
    feature_selector = joblib.load('improved_wazuh_feature_selector.joblib')
    return model, scaler, encoder, agent_encoder, agent_type_encoder, tactic_encoder, feature_selector

def extract_single_log_features_improved(log_entry, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder):
    """Extract features from a single Wazuh log entry with improved features"""
    features = np.zeros(len(feature_columns))
    
    # Time-based features
    try:
        timestamp = pd.to_datetime(log_entry['timestamp'], errors='coerce')
        features[feature_columns.index('hour')] = timestamp.hour if pd.notna(timestamp) else 0
        features[feature_columns.index('day_of_week')] = timestamp.dayofweek if pd.notna(timestamp) else 0
        features[feature_columns.index('month')] = timestamp.month if pd.notna(timestamp) else 0
        features[feature_columns.index('is_weekend')] = 1 if timestamp.dayofweek in [5, 6] else 0
        features[feature_columns.index('is_business_hour')] = 1 if 9 <= timestamp.hour <= 17 else 0
        features[feature_columns.index('is_night')] = 1 if timestamp.hour >= 22 or timestamp.hour <= 6 else 0
        features[feature_columns.index('is_morning')] = 1 if 6 <= timestamp.hour <= 12 else 0
        features[feature_columns.index('is_afternoon')] = 1 if 12 <= timestamp.hour <= 18 else 0
        features[feature_columns.index('is_evening')] = 1 if 18 <= timestamp.hour <= 22 else 0
    except:
        pass
    
    # Agent-based features
    features[feature_columns.index('agent_count')] = 1
    features[feature_columns.index('unique_agents')] = 1
    
    # Rule-based features
    try:
        rule_level = float(log_entry.get('rule.level', 0))
        features[feature_columns.index('rule_level_numeric')] = rule_level
        features[feature_columns.index('rule_id_numeric')] = float(log_entry.get('rule.id', 0))
        
        # Severity features
        features[feature_columns.index('severity_high')] = 1 if rule_level >= 10 else 0
        features[feature_columns.index('severity_medium')] = 1 if 7 <= rule_level < 10 else 0
        features[feature_columns.index('severity_low')] = 1 if rule_level < 7 else 0
    except:
        pass
    
    # MITRE ATT&CK features
    technique_str = str(log_entry.get('rule.mitre.technique', ''))
    features[feature_columns.index('mitre_technique_count')] = technique_str.count('[')
    features[feature_columns.index('has_mitre_technique')] = 1 if technique_str and technique_str != 'nan' else 0
    
    # Agent encoding
    try:
        agent_name = log_entry.get('agent.name', 'unknown')
        features[feature_columns.index('agent_name_encoded')] = agent_encoder.transform([agent_name])[0]
        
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
        
        features[feature_columns.index('agent_type_encoded')] = agent_type_encoder.transform([agent_type])[0]
    except:
        features[feature_columns.index('agent_name_encoded')] = 0
        features[feature_columns.index('agent_type_encoded')] = 0
    
    # Tactic encoding
    try:
        tactic = log_entry.get('rule.mitre.tactic', 'unknown')
        features[feature_columns.index('tactic_encoded')] = tactic_encoder.transform([tactic])[0]
    except:
        features[feature_columns.index('tactic_encoded')] = 0
    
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
        if f'keyword_{keyword}' in feature_columns:
            features[feature_columns.index(f'keyword_{keyword}')] = 1 if keyword in description else 0
    
    return features

def predict_wazuh_attack_improved(model, scaler, encoder, log_entry, feature_columns, 
                                agent_encoder, agent_type_encoder, tactic_encoder, feature_selector):
    """Predict attack type for a Wazuh log entry with improved model"""
    # Extract features
    features = extract_single_log_features_improved(log_entry, feature_columns, 
                                                  agent_encoder, agent_type_encoder, tactic_encoder)
    
    # Ensure data is 2D
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Apply feature selection
    features_selected = feature_selector.transform(features)
    
    # Scale the data
    features_scaled = scaler.transform(features_selected)
    
    # Make prediction
    prediction_encoded = model.predict(features_scaled)
    prediction_prob = model.predict_proba(features_scaled)
    
    # Decode the prediction
    attack_type = encoder.inverse_transform(prediction_encoded)[0]
    confidence = max(prediction_prob[0])
    
    return {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': encoder.classes_
    }


# Example usage
if __name__ == "__main__":
    # Load the improved model
    model, scaler, encoder, agent_encoder, agent_type_encoder, tactic_encoder, feature_selector = load_improved_wazuh_model()
    
    # Example log entries for different attack types
   

    # test_logs =[
    #     {
    #     'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
    #     'agent.name': 'wazuh-agent',
    #     'rule.mitre.id': 'T1110',
    #     'rule.mitre.tactic': 'Credential Access',
    #     'rule.description': 'Multiple failed login attempts detected',
    #     'rule.level': '12',
    #     'rule.id': '5551',
    #     'rule.mitre.technique': '["Brute Force"]'
    # },
    # {
    #     'timestamp': 'Aug 01, 2025 @ 08:19:55.000',
    #     'agent.name': 'debian',
    #     'rule.mitre.id': 'T1078',
    #     'rule.mitre.tactic': 'Persistence, Privilege Escalation, Defense Evasion',
    #     'rule.description': 'PAM: Login session opened.',
    #     'rule.level': '3',
    #     'rule.id': '5501',
    #     'rule.mitre.technique': '["Valid Accounts"]'
    # },
    # {
    #     'timestamp': 'Aug 03, 2025 @ 21:33:27.000',
    #     'agent.name': 'wazuh-agent',
    #     'rule.mitre.id': 'T1098',
    #     'rule.mitre.tactic': 'Persistence',
    #     'rule.description': 'User account permissions modified',
    #     'rule.level': '7',
    #     'rule.id': '5555',
    #     'rule.mitre.technique': '["Account Manipulation"]'
    # },
    # {
    #     'timestamp': 'Aug 02, 2025 @ 02:07:44.000',
    #     'agent.name': 'centos',
    #     'rule.mitre.id': 'T1110.001',
    #     'rule.mitre.tactic': 'Credential Access',
    #     'rule.description': 'Login attempt with invalid user',
    #     'rule.level': '5',
    #     'rule.id': '5504',
    #     'rule.mitre.technique': '["Brute Force: Password Guessing"]'
    # },
    # {
    #     'timestamp': 'Aug 01, 2025 @ 13:55:06.000',
    #     'agent.name': 'debian',
    #     'rule.mitre.id': 'T1609',
    #     'rule.mitre.tactic': 'Defense Evasion',
    #     'rule.description': 'PAM misconfiguration: cannot open shared object',
    #     'rule.level': '4',
    #     'rule.id': '5553',
    #     'rule.mitre.technique': '["Container Administration Command"]'
    # }

    # ] 
    test_logs = [
        {
            'name': 'Brute Force Attack',
            'log': {
                'timestamp': 'Aug 04, 2025 @ 03:17:42.000',
                'agent.name': 'ubuntu-server',
                'rule.mitre.id': 'T1078, T1110',
                'rule.mitre.tactic': 'Persistence, Credential Access',
                'rule.description': 'Multiple failed SSH login attempts followed by a successful connection from a suspicious IP (203.0.113.45)',
                'rule.level': '14',
                'rule.id': '6620',
                'rule.mitre.technique': '["Valid Accounts", "Brute Force"]'
            }
        },
        {
            'name': 'Command Execution Attack',
            'log': {
                'timestamp': 'Aug 03, 2025 @ 22:45:11.000',
                'agent.name': 'centos-prod',
                'rule.mitre.id': 'T1059, T1086',
                'rule.mitre.tactic': 'Execution',
                'rule.description': 'Detected execution of encoded PowerShell commands to download external payload from malicious domain (evil.example.com)',
                'rule.level': '13',
                'rule.id': '7712',
                'rule.mitre.technique': '["Command and Scripting Interpreter", "PowerShell"]'
            }
        },
        {
            'name': 'Credential Dumping Attack',
            'log': {
                'timestamp': 'Aug 04, 2025 @ 09:58:29.000',
                'agent.name': 'debian-db',
                'rule.mitre.id': 'T1003.002, T1555',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Access to LSASS memory detected along with suspicious browser credential dumping activity',
                'rule.level': '15',
                'rule.id': '8841',
                'rule.mitre.technique': '["OS Credential Dumping: LSASS Memory", "Credentials from Password Stores"]'
            }
        },
        {
            'name': 'Lateral Movement Attack',
            'log': {
                'timestamp': 'Aug 03, 2025 @ 16:12:54.000',
                'agent.name': 'wazuh-agent',
                'rule.mitre.id': 'T1021, T1105',
                'rule.mitre.tactic': 'Lateral Movement, Command and Control',
                'rule.description': 'SMB session established from compromised workstation, followed by outbound connection to known C2 server',
                'rule.level': '12',
                'rule.id': '9982',
                'rule.mitre.technique': '["Remote Services", "Ingress Tool Transfer"]'
            }
        },
        {
            'name': 'Denial of Service Attack',
            'log': {
                'timestamp': 'Aug 04, 2025 @ 11:21:37.000',
                'agent.name': 'redhat-core',
                'rule.mitre.id': 'T1499, T1498',
                'rule.mitre.tactic': 'Impact',
                'rule.description': 'High CPU load and network saturation detected, indicating potential Denial-of-Service and data destruction attempts',
                'rule.level': '16',
                'rule.id': '11021',
                'rule.mitre.technique': '["Endpoint Denial of Service", "Network Denial of Service"]'
            }
        }
    ]

    print("=== Improved Wazuh Model Predictions ===")
    for test_log in test_logs:
        print(f"\nTest: {test_log['name']}")
        print("-" * 40)
        
        result = predict_wazuh_attack_improved(model, scaler, encoder, test_log['log'], 
                                             ['hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 'is_night', 'is_morning', 'is_afternoon', 'is_evening', 'agent_count', 'unique_agents', 'rule_level_numeric', 'rule_id_numeric', 'mitre_technique_count', 'has_mitre_technique', 'agent_name_encoded', 'agent_type_encoded', 'tactic_encoded', 'severity_high', 'severity_medium', 'severity_low', 'keyword_attack', 'keyword_brute', 'keyword_force', 'keyword_password', 'keyword_login', 'keyword_failed', 'keyword_successful', 'keyword_suspicious', 'keyword_malware', 'keyword_virus', 'keyword_exploit', 'keyword_vulnerability', 'keyword_scan', 'keyword_port', 'keyword_connection', 'keyword_network', 'keyword_firewall', 'keyword_access', 'keyword_denied', 'keyword_authentication', 'keyword_authorization', 'keyword_session', 'keyword_timeout', 'keyword_error', 'keyword_ssh', 'keyword_web', 'keyword_database', 'keyword_admin', 'keyword_privilege', 'keyword_escalation', 'keyword_container', 'keyword_docker', 'keyword_kubernetes', 'keyword_process', 'keyword_injection', 'keyword_file', 'keyword_system', 'keyword_permission', 'keyword_group', 'keyword_domain', 'keyword_service'], agent_encoder, agent_type_encoder, 
                                             tactic_encoder, feature_selector)
        
        print(f"Predicted Attack: {result['attack_type']}")
        print(f"Confidence: {result['confidence']:.3f}")
        print("All class probabilities:")
        for class_name, prob in zip(result['all_classes'], result['probabilities']):
            print(f"  {class_name}: {prob:.3f}")
