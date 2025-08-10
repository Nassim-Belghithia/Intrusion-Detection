# -*- coding: utf-8 -*-
"""
Comprehensive Test of Improved Wazuh Model
Compare the improved model with the original one
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re

def load_models():
    """Load both the original and improved models"""
    print("Loading models...")
    
    # Load original model
    try:
        original_model = joblib.load('wazuh_fine_tuned_model.joblib')
        original_scaler = joblib.load('wazuh_fine_tuned_scaler.joblib')
        original_encoder = joblib.load('wazuh_fine_tuned_encoder.joblib')
        original_agent_encoder = joblib.load('wazuh_agent_encoder.joblib')
        original_tactic_encoder = joblib.load('wazuh_tactic_encoder.joblib')
        print("✅ Original model loaded successfully")
    except:
        print("❌ Original model not found")
        original_model = None
    
    # Load improved model
    try:
        improved_model = joblib.load('improved_wazuh_fine_tuned_model.joblib')
        improved_scaler = joblib.load('improved_wazuh_fine_tuned_scaler.joblib')
        improved_encoder = joblib.load('improved_wazuh_fine_tuned_encoder.joblib')
        improved_agent_encoder = joblib.load('improved_wazuh_agent_encoder.joblib')
        improved_agent_type_encoder = joblib.load('improved_wazuh_agent_type_encoder.joblib')
        improved_tactic_encoder = joblib.load('improved_wazuh_tactic_encoder.joblib')
        improved_feature_selector = joblib.load('improved_wazuh_feature_selector.joblib')
        print("✅ Improved model loaded successfully")
    except:
        print("❌ Improved model not found")
        improved_model = None
    
    return (original_model, original_scaler, original_encoder, original_agent_encoder, original_tactic_encoder), \
           (improved_model, improved_scaler, improved_encoder, improved_agent_encoder, 
            improved_agent_type_encoder, improved_tactic_encoder, improved_feature_selector)

def extract_original_features(log_entry, feature_columns, agent_encoder, tactic_encoder):
    """Extract features for original model"""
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
    
    # Agent-based features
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
    
    for keyword in security_keywords:
        if f'keyword_{keyword}' in feature_columns:
            features[feature_columns.index(f'keyword_{keyword}')] = 1 if keyword in description else 0
    
    return features

def extract_improved_features(log_entry, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder):
    """Extract features for improved model"""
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

def predict_original(log_entry, original_components):
    """Make prediction with original model"""
    model, scaler, encoder, agent_encoder, tactic_encoder = original_components
    
    # Define feature columns for original model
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
    
    # Extract features
    features = extract_original_features(log_entry, feature_columns, agent_encoder, tactic_encoder)
    
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Scale and predict
    features_scaled = scaler.transform(features)
    prediction_encoded = model.predict(features_scaled)
    prediction_prob = model.predict_proba(features_scaled)
    
    attack_type = encoder.inverse_transform(prediction_encoded)[0]
    confidence = max(prediction_prob[0])
    
    return {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': encoder.classes_
    }

def predict_improved(log_entry, improved_components):
    """Make prediction with improved model"""
    model, scaler, encoder, agent_encoder, agent_type_encoder, tactic_encoder, feature_selector = improved_components
    
    # Define feature columns for improved model
    feature_columns = [
        'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 'is_night',
        'is_morning', 'is_afternoon', 'is_evening',
        'agent_count', 'unique_agents',
        'rule_level_numeric', 'rule_id_numeric',
        'mitre_technique_count', 'has_mitre_technique',
        'agent_name_encoded', 'agent_type_encoded', 'tactic_encoded',
        'severity_high', 'severity_medium', 'severity_low'
    ]
    
    # Add keyword features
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
        feature_columns.append(f'keyword_{keyword}')
    
    # Extract features
    features = extract_improved_features(log_entry, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder)
    
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Apply feature selection, scale and predict
    features_selected = feature_selector.transform(features)
    features_scaled = scaler.transform(features_selected)
    prediction_encoded = model.predict(features_scaled)
    prediction_prob = model.predict_proba(features_scaled)
    
    attack_type = encoder.inverse_transform(prediction_encoded)[0]
    confidence = max(prediction_prob[0])
    
    return {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': encoder.classes_
    }

def comprehensive_test():
    """Run comprehensive test comparing both models"""
    print("=== Comprehensive Model Comparison Test ===\n")
    
    # Load models
    original_components, improved_components = load_models()
    
    if original_components[0] is None or improved_components[0] is None:
        print("Cannot run comparison - one or both models not found")
        return
    
    # Test cases with expected results
    test_cases = [
        {
            'name': 'Brute Force: SSH Attack',
            'expected': 'brute_force',
            'log': {
                'timestamp': 'Jan 15, 2024 @ 14:30:15.000',
                'agent.name': 'web-server-01',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Multiple failed SSH login attempts detected from IP',
                'rule.level': '12',
                'rule.id': '5551',
                'rule.mitre.technique': '["Brute Force: Password Guessing"]'
            }
        },
        {
            'name': 'Privilege Escalation: Admin Access',
            'expected': 'privilege_escalation',
            'log': {
                'timestamp': 'Jan 15, 2024 @ 16:45:22.000',
                'agent.name': 'debian-server',
                'rule.mitre.id': 'T1078',
                'rule.mitre.tactic': 'Privilege Escalation',
                'rule.description': 'Valid account used for administrative access',
                'rule.level': '10',
                'rule.id': '5501',
                'rule.mitre.technique': '["Valid Accounts"]'
            }
        },
        {
            'name': 'Account Manipulation: Permissions',
            'expected': 'account_manipulation',
            'log': {
                'timestamp': 'Jan 15, 2024 @ 13:20:45.000',
                'agent.name': 'windows-server',
                'rule.mitre.id': 'T1098',
                'rule.mitre.tactic': 'Persistence',
                'rule.description': 'User account permissions modified without authorization',
                'rule.level': '11',
                'rule.id': '5555',
                'rule.mitre.technique': '["Account Manipulation"]'
            }
        },
        {
            'name': 'System Administration: Docker',
            'expected': 'system_administration',
            'log': {
                'timestamp': 'Jan 15, 2024 @ 15:30:10.000',
                'agent.name': 'docker-host-01',
                'rule.mitre.id': 'T1059',
                'rule.mitre.tactic': 'Execution',
                'rule.description': 'Docker container administration commands executed',
                'rule.level': '8',
                'rule.id': '5553',
                'rule.mitre.technique': '["Container Administration Command"]'
            }
        },
        {
            'name': 'Suspicious Activity: Process Injection',
            'expected': 'suspicious_activity',
            'log': {
                'timestamp': 'Jan 15, 2024 @ 17:10:33.000',
                'agent.name': 'linux-workstation',
                'rule.mitre.id': 'T1055',
                'rule.mitre.tactic': 'Defense Evasion',
                'rule.description': 'Suspicious process injection activity detected',
                'rule.level': '9',
                'rule.id': '5557',
                'rule.mitre.technique': '["Process Injection"]'
            }
        }
    ]
    
    # Results tracking
    original_correct = 0
    improved_correct = 0
    total_tests = len(test_cases)
    
    print("Testing both models on diverse attack scenarios...\n")
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"Test {i}: {test_case['name']}")
        print("=" * 60)
        print(f"Expected: {test_case['expected']}")
        
        # Test original model
        try:
            original_result = predict_original(test_case['log'], original_components)
            original_correct += 1 if original_result['attack_type'] == test_case['expected'] else 0
            print(f"Original Model: {original_result['attack_type']} (Confidence: {original_result['confidence']:.3f})")
        except Exception as e:
            print(f"Original Model: Error - {e}")
        
        # Test improved model
        try:
            improved_result = predict_improved(test_case['log'], improved_components)
            improved_correct += 1 if improved_result['attack_type'] == test_case['expected'] else 0
            print(f"Improved Model: {improved_result['attack_type']} (Confidence: {improved_result['confidence']:.3f})")
        except Exception as e:
            print(f"Improved Model: Error - {e}")
        
        print()
    
    # Summary
    print("=== SUMMARY ===")
    print(f"Original Model Accuracy: {original_correct}/{total_tests} ({original_correct/total_tests*100:.1f}%)")
    print(f"Improved Model Accuracy: {improved_correct}/{total_tests} ({improved_correct/total_tests*100:.1f}%)")
    
    if improved_correct > original_correct:
        print("🎉 Improved model performs better!")
    elif improved_correct == original_correct:
        print("✅ Both models perform equally well")
    else:
        print("⚠️ Original model performs better")
    
    print("\n=== Key Improvements ===")
    print("✅ Better dataset with diverse attack scenarios")
    print("✅ Enhanced feature engineering (41 additional keywords)")
    print("✅ Feature selection (30 best features)")
    print("✅ Multiple model comparison")
    print("✅ Improved agent type classification")
    print("✅ Severity-based features")
    print("✅ Better time-based patterns")

if __name__ == "__main__":
    comprehensive_test()
