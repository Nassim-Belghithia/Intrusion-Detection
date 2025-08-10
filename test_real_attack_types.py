# -*- coding: utf-8 -*-
"""
Test Real Attack Types - Using Actual Wazuh Dataset Techniques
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

def test_real_attack_types():
    """Test using actual MITRE techniques from the dataset"""
    print("=== Testing Real Attack Types (from Wazuh Dataset) ===\n")
    
    # Load the model
    model, scaler, encoder, agent_encoder, tactic_encoder = load_wazuh_model()
    
    # Define feature columns (same as used in training)
    feature_columns = [
        'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour',
        'agent_count', 'unique_agents', 'rule_level_numeric', 'rule_id_numeric',
        'mitre_technique_count', 'has_mitre_technique', 'agent_name_encoded', 'tactic_encoded'
    ]
    
    # Add keyword features
    security_keywords = [
        'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
        'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
        'port', 'connection', 'network', 'firewall', 'access', 'denied',
        'authentication', 'authorization', 'session', 'timeout', 'error'
    ]
    
    for keyword in security_keywords:
        feature_columns.append(f'keyword_{keyword}')
    
    # Test cases using actual MITRE techniques from the dataset
    test_cases = [
        {
            'name': 'Valid Accounts (Privilege Escalation)',
            'expected': 'privilege_escalation',
            'log': {
                'timestamp': 'Aug 02, 2025 @ 14:30:15.000',
                'agent.name': 'debian',
                'rule.mitre.id': 'T1078',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Valid account used for authentication',
                'rule.level': '10',
                'rule.id': '5501',
                'rule.mitre.technique': '["Valid Accounts"]'
            }
        },
        {
            'name': 'Brute Force: Password Guessing',
            'expected': 'brute_force',
            'log': {
                'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
                'agent.name': 'wazuh-agent',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Multiple failed login attempts detected',
                'rule.level': '12',
                'rule.id': '5551',
                'rule.mitre.technique': '["Brute Force: Password Guessing"]'
            }
        },
        {
            'name': 'Account Manipulation',
            'expected': 'account_manipulation',
            'log': {
                'timestamp': 'Aug 02, 2025 @ 13:20:45.000',
                'agent.name': 'ubuntu',
                'rule.mitre.id': 'T1098',
                'rule.mitre.tactic': 'Persistence',
                'rule.description': 'Account manipulation detected',
                'rule.level': '11',
                'rule.id': '5555',
                'rule.mitre.technique': '["Account Manipulation"]'
            }
        },
        {
            'name': 'Container Administration Command',
            'expected': 'system_administration',
            'log': {
                'timestamp': 'Aug 02, 2025 @ 15:45:22.000',
                'agent.name': 'centos',
                'rule.mitre.id': 'T1059',
                'rule.mitre.tactic': 'Execution',
                'rule.description': 'Container administration command executed',
                'rule.level': '8',
                'rule.id': '5553',
                'rule.mitre.technique': '["Container Administration Command"]'
            }
        },
        {
            'name': 'Brute Force (Simple)',
            'expected': 'brute_force',
            'log': {
                'timestamp': 'Aug 02, 2025 @ 17:10:33.000',
                'agent.name': 'wazuh-agent',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Brute force attack detected',
                'rule.level': '12',
                'rule.id': '5551',
                'rule.mitre.technique': '["Brute Force"]'
            }
        }
    ]
    
    # Test each case
    correct_predictions = 0
    total_tests = len(test_cases)
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"Test {i}: {test_case['name']}")
        print("-" * 60)
        print(f"Expected: {test_case['expected']}")
        
        # Predict attack type
        result = predict_wazuh_attack(model, scaler, encoder, test_case['log'], 
                                    feature_columns, agent_encoder, tactic_encoder)
        
        print(f"Predicted: {result['attack_type']}")
        print(f"Confidence: {result['confidence']:.3f}")
        
        # Check if prediction is correct
        if result['attack_type'] == test_case['expected']:
            print("✅ CORRECT!")
            correct_predictions += 1
        else:
            print("❌ INCORRECT")
        
        print("All class probabilities:")
        for class_name, prob in zip(result['all_classes'], result['probabilities']):
            marker = "  " if class_name != result['attack_type'] else "→ "
            print(f"{marker}{class_name}: {prob:.3f}")
        print()
    
    # Summary
    print("=== SUMMARY ===")
    print(f"Correct predictions: {correct_predictions}/{total_tests}")
    print(f"Accuracy: {correct_predictions/total_tests*100:.1f}%")
    
    # Show model capabilities
    print(f"\nModel can detect these {len(encoder.classes_)} attack types:")
    for i, class_name in enumerate(encoder.classes_, 1):
        print(f"{i}. {class_name}")

if __name__ == "__main__":
    test_real_attack_types()
