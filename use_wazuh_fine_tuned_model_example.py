# -*- coding: utf-8 -*-
"""
Fine-tuned Wazuh Intrusion Detection Model Usage Example
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re

def load_wazuh_model():
    """Load the fine-tuned Wazuh model and components"""
    model = joblib.load('wazuh_fine_tuned_model.joblib')
    scaler = joblib.load('wazuh_fine_tuned_scaler.joblib')
    encoder = joblib.load('wazuh_fine_tuned_encoder.joblib')
    agent_encoder = joblib.load('wazuh_agent_encoder.joblib')
    tactic_encoder = joblib.load('wazuh_tactic_encoder.joblib')
    return model, scaler, encoder, agent_encoder, tactic_encoder

def extract_single_log_features(log_entry, feature_columns, agent_encoder, tactic_encoder):
    """Extract features from a single Wazuh log entry"""
    features = np.zeros(len(feature_columns))
    
    # Time-based features
    try:
        timestamp = pd.to_datetime(log_entry['timestamp'], errors='coerce')
        features[feature_columns.index('hour')] = timestamp.hour if pd.notna(timestamp) else 0
        features[feature_columns.index('day_of_week')] = timestamp.dayofweek if pd.notna(timestamp) else 0
        features[feature_columns.index('month')] = timestamp.month if pd.notna(timestamp) else 0
        features[feature_columns.index('is_weekend')] = 1 if timestamp.dayofweek in [5, 6] else 0
        features[feature_columns.index('is_business_hour')] = 1 if 9 <= timestamp.hour <= 17 else 0
    except:
        pass
    
    # Agent-based features (simplified for single log)
    features[feature_columns.index('agent_count')] = 1
    features[feature_columns.index('unique_agents')] = 1
    
    # Rule-based features
    try:
        features[feature_columns.index('rule_level_numeric')] = float(log_entry.get('rule.level', 0))
        features[feature_columns.index('rule_id_numeric')] = float(log_entry.get('rule.id', 0))
    except:
        pass
    
    # MITRE ATT&CK features
    technique_str = str(log_entry.get('rule.mitre.technique', ''))
    features[feature_columns.index('mitre_technique_count')] = technique_str.count('[')
    features[feature_columns.index('has_mitre_technique')] = 1 if technique_str and technique_str != 'nan' else 0
    
    # Agent and tactic encoding
    try:
        agent_name = log_entry.get('agent.name', 'unknown')
        features[feature_columns.index('agent_name_encoded')] = agent_encoder.transform([agent_name])[0]
    except:
        features[feature_columns.index('agent_name_encoded')] = 0
    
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
        'authentication', 'authorization', 'session', 'timeout', 'error'
    ]
    
    for i, keyword in enumerate(security_keywords):
        if f'keyword_{keyword}' in feature_columns:
            features[feature_columns.index(f'keyword_{keyword}')] = 1 if keyword in description else 0
    
    return features

def predict_wazuh_attack(model, scaler, encoder, log_entry, feature_columns, agent_encoder, tactic_encoder):
    """Predict attack type for a Wazuh log entry"""
    # Extract features
    features = extract_single_log_features(log_entry, feature_columns, agent_encoder, tactic_encoder)
    
    # Ensure data is 2D
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Scale the data
    features_scaled = scaler.transform(features)
    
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
    # Load the fine-tuned model
    model, scaler, encoder, agent_encoder, tactic_encoder = load_wazuh_model()
    
    # Example log entry (you would replace this with real Wazuh log data)
    sample_log = {
        'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
        'agent.name': 'wazuh-agent',
        'rule.mitre.id': 'T1110',
        'rule.mitre.tactic': 'Credential Access',
        'rule.description': 'Multiple failed login attempts detected',
        'rule.level': '12',
        'rule.id': '5551',
        'rule.mitre.technique': '["Brute Force"]'
    }
    
    # Predict attack type
    result = predict_wazuh_attack(model, scaler, encoder, sample_log, 
                                ['hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 'agent_count', 'unique_agents', 'rule_level_numeric', 'rule_id_numeric', 'mitre_technique_count', 'has_mitre_technique', 'agent_name_encoded', 'tactic_encoded', 'keyword_attack', 'keyword_brute', 'keyword_force', 'keyword_password', 'keyword_login', 'keyword_failed', 'keyword_successful', 'keyword_suspicious', 'keyword_malware', 'keyword_virus', 'keyword_exploit', 'keyword_vulnerability', 'keyword_scan', 'keyword_port', 'keyword_connection', 'keyword_network', 'keyword_firewall', 'keyword_access', 'keyword_denied', 'keyword_authentication', 'keyword_authorization', 'keyword_session', 'keyword_timeout', 'keyword_error'], agent_encoder, tactic_encoder)
    print(f"Predicted Attack: {result['attack_type']}")
    print(f"Confidence: {result['confidence']:.3f}")
    print(f"All class probabilities:")
    for i, (class_name, prob) in enumerate(zip(result['all_classes'], result['probabilities'])):
        print(f"  {class_name}: {prob:.3f}")
