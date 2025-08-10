# -*- coding: utf-8 -*-
"""
Quick test of improved hybrid prediction system
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re

def load_hybrid_models():
    """Load both the improved Wazuh model and the original CICIDS-2017 model"""
    # Load improved Wazuh model components
    wazuh_model = joblib.load('improved_wazuh_fine_tuned_model.joblib')
    wazuh_scaler = joblib.load('improved_wazuh_fine_tuned_scaler.joblib')
    wazuh_encoder = joblib.load('improved_wazuh_fine_tuned_encoder.joblib')
    wazuh_agent_encoder = joblib.load('improved_wazuh_agent_encoder.joblib')
    wazuh_agent_type_encoder = joblib.load('improved_wazuh_agent_type_encoder.joblib')
    wazuh_tactic_encoder = joblib.load('improved_wazuh_tactic_encoder.joblib')
    wazuh_feature_selector = joblib.load('improved_wazuh_feature_selector.joblib')
    
    # Load original CICIDS-2017 model components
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

def extract_cicids_features(log_entry):
    """Extract features compatible with CICIDS-2017 model from Wazuh log"""
    # Create a more sophisticated feature vector based on Wazuh log characteristics
    # This maps Wazuh log features to CICIDS-2017 feature space more accurately
    
    # Initialize with zeros (CICIDS-2017 has 78 features)
    features = np.zeros(78)
    
    try:
        # Map timestamp to time-based features
        timestamp = pd.to_datetime(log_entry['timestamp'], errors='coerce')
        if pd.notna(timestamp):
            # Flow duration (normalized by hour of day)
            features[0] = timestamp.hour / 24.0
            # Flow duration (normalized by day of week)
            features[1] = timestamp.dayofweek / 7.0
        
        # Map rule level and MITRE techniques to flow characteristics
        rule_level = float(log_entry.get('rule.level', 0))
        technique_str = str(log_entry.get('rule.mitre.technique', '')).lower()
        description = str(log_entry.get('rule.description', '')).lower()
        agent_name = log_entry.get('agent.name', '').lower()
        
        # Flow duration based on severity and attack type
        if rule_level >= 15:  # Critical
            features[2] = 1000000  # Long flow duration for critical attacks
        elif rule_level >= 10:  # High
            features[2] = 500000   # Medium flow duration for high severity
        else:
            features[2] = 100000   # Short flow duration for low severity
        
        # Total Fwd packets based on attack type
        if 'brute force' in technique_str or 'brute' in description:
            features[3] = 1000  # High packet count for brute force
        elif 'ddos' in description or 'dos' in description:
            features[3] = 5000  # Very high packet count for DDoS
        elif 'scan' in description:
            features[3] = 500   # Medium packet count for scanning
        else:
            features[3] = 100   # Low packet count for normal traffic
        
        # Total Backward packets (usually fewer than forward)
        features[4] = features[3] * 0.3
        
        # Total Length of Fwd packets based on agent type and attack
        if 'server' in agent_name:
            if 'database' in agent_name:
                features[5] = 5000  # Large packets for database
            else:
                features[5] = 2000  # Medium packets for servers
        elif 'web' in agent_name:
            features[5] = 1500  # Web traffic packets
        else:
            features[5] = 1000  # Default packet size
        
        # Total Length of Bwd packets
        features[6] = features[5] * 0.4
        
        # Fwd packet length statistics based on attack type
        if 'brute force' in technique_str:
            features[7] = 0.9   # Fwd packet length max
            features[8] = 0.1   # Fwd packet length min
            features[9] = 0.5   # Fwd packet length mean
        elif 'credential' in technique_str:
            features[7] = 0.8   # Fwd packet length max
            features[8] = 0.2   # Fwd packet length min
            features[9] = 0.6   # Fwd packet length mean
        elif 'execution' in technique_str:
            features[7] = 0.9   # Fwd packet length max
            features[8] = 0.3   # Fwd packet length min
            features[9] = 0.7   # Fwd packet length mean
        elif 'ddos' in description or 'dos' in description:
            features[7] = 0.7   # Fwd packet length max
            features[8] = 0.1   # Fwd packet length min
            features[9] = 0.3   # Fwd packet length mean
        else:
            features[7] = 0.6   # Fwd packet length max
            features[8] = 0.2   # Fwd packet length min
            features[9] = 0.4   # Fwd packet length mean
        
        # Map description keywords to flow characteristics
        if 'ssh' in description:
            features[10] = 22   # Destination port
            features[11] = 0.8  # Flow bytes/s
        elif 'web' in description or 'http' in description:
            features[10] = 80   # Destination port
            features[11] = 0.6  # Flow bytes/s
        elif 'database' in description or 'sql' in description:
            features[10] = 3306 # Destination port
            features[11] = 0.9  # Flow bytes/s
        elif 'ftp' in description:
            features[10] = 21   # Destination port
            features[11] = 0.7  # Flow bytes/s
        else:
            features[10] = 443  # Default HTTPS port
            features[11] = 0.5  # Default flow rate
        
        # Flow packets/s based on attack type
        if 'ddos' in description or 'dos' in description:
            features[12] = 0.9  # High packet rate for DoS
        elif 'brute force' in technique_str:
            features[12] = 0.7  # Medium packet rate for brute force
        elif 'scan' in description:
            features[12] = 0.5  # Medium packet rate for scanning
        else:
            features[12] = 0.3  # Low packet rate for normal traffic
        
        # Flow IAT (Inter-Arrival Time) statistics
        if rule_level >= 15:  # Critical attacks
            features[13] = 0.1  # Low IAT mean (fast arrival)
            features[14] = 0.2  # Low IAT std (consistent timing)
        elif rule_level >= 10:  # High severity
            features[13] = 0.3  # Medium IAT mean
            features[14] = 0.4  # Medium IAT std
        else:
            features[13] = 0.6  # High IAT mean (slow arrival)
            features[14] = 0.5  # High IAT std (variable timing)
        
        # Fill remaining features with calculated values
        for i in range(15, 78):
            if i < 30:
                features[i] = features[i-15] * 0.1  # Min values
            elif i < 45:
                features[i] = features[i-30] * 2.0  # Max values
            elif i < 60:
                features[i] = features[i-45] * 0.2  # Std values
            else:
                features[i] = features[i-60]  # Copy base values
        
    except Exception as e:
        # If extraction fails, use more realistic default values
        features = np.array([
            0.5, 0.5, 100000, 100, 30, 1000, 400, 0.6, 0.2, 0.4, 443, 0.5, 0.3, 0.6, 0.5,
            0.06, 1.2, 0.5, 0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000,
            100, 10, 200, 20, 30, 3, 60, 6, 1000, 100, 2000, 200, 400, 40, 800, 80,
            0.6, 0.2, 0.4, 0.13, 0.48, 0.16, 0.32, 0.11, 0.5, 0.3, 0.6, 0.5, 0.06, 1.2, 0.5,
            0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000, 100, 10, 200, 20, 30
        ])
    
    return features

def predict_with_cicids_model(log_entry, models):
    """Get prediction from CICIDS-2017 model"""
    cicids_components = models['cicids']
    
    # Extract features compatible with CICIDS-2017
    features = extract_cicids_features(log_entry)
    
    # Ensure data is 2D
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Scale the data
    features_scaled = cicids_components['scaler'].transform(features)
    
    # Make prediction
    prediction_encoded = cicids_components['model'].predict(features_scaled)
    prediction_prob = cicids_components['model'].predict_proba(features_scaled)
    
    # Decode the prediction
    attack_type = cicids_components['encoder'].inverse_transform(prediction_encoded)[0]
    confidence = max(prediction_prob[0])
    
    return {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': cicids_components['encoder'].classes_
    }

if __name__ == "__main__":
    print("Loading models...")
    models = load_hybrid_models()
    print("✅ Models loaded!")
    
    # Test specific attack types
    test_cases = [
        {
            'name': 'DDoS Attack',
            'log': {
                'timestamp': 'Aug 05, 2025 @ 15:23:55.000',
                'agent.name': 'edge-firewall',
                'rule.mitre.id': 'T1499',
                'rule.mitre.tactic': 'Impact',
                'rule.description': 'High volume of traffic from multiple IPs overwhelming the target server.',
                'rule.level': '18',
                'rule.id': '7150',
                'rule.mitre.technique': '["Distributed Denial of Service"]'
            }
        },
        {
            'name': 'FTP Brute Force',
            'log': {
                'timestamp': 'Aug 03, 2025 @ 22:10:44.000',
                'agent.name': 'ftp-server',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Repeated FTP login attempts using Patator tool from IP 198.51.100.23.',
                'rule.level': '15',
                'rule.id': '6892',
                'rule.mitre.technique': '["Brute Force", "FTP"]'
            }
        },
        {
            'name': 'SQL Injection',
            'log': {
                'timestamp': 'Aug 04, 2025 @ 14:35:29.000',
                'agent.name': 'web-application',
                'rule.mitre.id': 'T1190',
                'rule.mitre.tactic': 'Initial Access',
                'rule.description': 'SQL injection attempt detected on login form from IP 192.0.2.10.',
                'rule.level': '16',
                'rule.id': '7005',
                'rule.mitre.technique': '["SQL Injection"]'
            }
        }
    ]
    
    print("\n" + "="*60)
    print("IMPROVED CICIDS-2017 MODEL TESTING")
    print("="*60)
    
    for test_case in test_cases:
        print(f"\n🔍 Testing: {test_case['name']}")
        print("-" * 40)
        
        result = predict_with_cicids_model(test_case['log'], models)
        
        print(f"🎯 Predicted Attack: {result['attack_type']}")
        print(f"📊 Confidence: {result['confidence']:.3f}")
        
        # Show top 3 predictions
        probs_with_classes = list(zip(result['all_classes'], result['probabilities']))
        probs_with_classes.sort(key=lambda x: x[1], reverse=True)
        
        print("\n📈 Top 3 Predictions:")
        for i, (class_name, prob) in enumerate(probs_with_classes[:3]):
            print(f"  {i+1}. {class_name}: {prob:.3f}")
        
        print("-" * 40)
