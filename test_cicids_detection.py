#!/usr/bin/env python3
"""
Test script to debug CICIDS model predictions
"""

import joblib
import numpy as np
import pandas as pd

def test_cicids_model():
    """Test CICIDS model with different attack types"""
    
    # Load CICIDS model components
    print("Loading CICIDS model components...")
    cicids_model = joblib.load('multiclass_model_gradient_boosting.joblib')
    cicids_scaler = joblib.load('multiclass_scaler_gradient_boosting.joblib')
    cicids_encoder = joblib.load('multiclass_encoder_gradient_boosting.joblib')
    
    print(f"Model classes: {cicids_encoder.classes_}")
    print(f"Number of features expected: {cicids_scaler.n_features_in_}")
    
    # Test different attack scenarios
    test_cases = [
        {
            'name': 'DDoS Attack',
            'description': 'High volume of HTTP requests detected from multiple IPs, potential DDoS attack.',
            'rule_level': 15,
            'technique': 'Network Denial of Service'
        },
        {
            'name': 'SQL Injection',
            'description': 'SQL injection attempt detected in login form.',
            'rule_level': 14,
            'technique': 'Exploit Public-Facing Application'
        },
        {
            'name': 'Port Scan',
            'description': 'Port scanning activity detected from IP 10.0.0.50, scanning ports 20-1024.',
            'rule_level': 8,
            'technique': 'Network Service Scanning'
        },
        {
            'name': 'FTP Brute Force',
            'description': 'Multiple failed FTP login attempts detected from IP 192.168.1.100.',
            'rule_level': 12,
            'technique': 'Brute Force'
        },
        {
            'name': 'XSS Attack',
            'description': 'Cross-site scripting (XSS) attempt detected in user input field.',
            'rule_level': 13,
            'technique': 'Exploit Public-Facing Application'
        }
    ]
    
    for test_case in test_cases:
        print(f"\n{'='*60}")
        print(f"Testing: {test_case['name']}")
        print(f"Description: {test_case['description']}")
        print(f"Level: {test_case['rule_level']}")
        print(f"Technique: {test_case['technique']}")
        print('-' * 60)
        
        # Extract features using the same logic as the main system
        features = extract_cicids_features_debug(test_case)
        
        # Make prediction
        features_scaled = cicids_scaler.transform(features.reshape(1, -1))
        prediction = cicids_model.predict(features_scaled)
        probabilities = cicids_model.predict_proba(features_scaled)
        
        # Get results
        predicted_class = cicids_encoder.inverse_transform(prediction)[0]
        confidence = max(probabilities[0])
        
        print(f"Predicted Class: {predicted_class}")
        print(f"Confidence: {confidence:.3f}")
        
        # Show top 3 predictions
        probs_with_classes = list(zip(cicids_encoder.classes_, probabilities[0]))
        probs_with_classes.sort(key=lambda x: x[1], reverse=True)
        
        print("Top 3 predictions:")
        for i, (class_name, prob) in enumerate(probs_with_classes[:3]):
            print(f"  {i+1}. {class_name}: {prob:.3f}")
        
        # Show feature values for debugging
        print(f"\nKey feature values:")
        print(f"  Flow Duration: {features[2]:.0f}")
        print(f"  Total Fwd Packets: {features[3]:.0f}")
        print(f"  Total Length Fwd: {features[5]:.0f}")
        print(f"  Fwd Packet Length Max: {features[7]:.3f}")
        print(f"  Flow Packets/s: {features[12]:.3f}")
        print(f"  Flow IAT Mean: {features[13]:.3f}")

def extract_cicids_features_debug(log_entry):
    """Extract features for debugging CICIDS model"""
    features = np.zeros(78)
    
    try:
        # Map timestamp to time-based features
        features[0] = 0.5  # Default hour
        features[1] = 0.5  # Default day of week
        
        # Map rule level and MITRE techniques to flow characteristics
        rule_level = float(log_entry.get('rule_level', 0))
        technique_str = str(log_entry.get('technique', '')).lower()
        description = str(log_entry.get('description', '')).lower()
        
        # Enhanced attack pattern detection
        is_ddos = any(keyword in description for keyword in ['ddos', 'denial', 'volume', 'multiple ips', 'high volume'])
        is_sql_injection = any(keyword in description for keyword in ['sql', 'injection', 'database'])
        is_ftp_attack = 'ftp' in description and ('failed' in description or 'attempt' in description)
        is_ssh_attack = 'ssh' in description and ('failed' in description or 'attempt' in description)
        is_web_attack = any(keyword in description for keyword in ['web', 'http', 'form', 'login'])
        is_port_scan = any(keyword in description for keyword in ['scan', 'port', 'nmap', 'reconnaissance'])
        
        print(f"  Attack detection:")
        print(f"    DDoS: {is_ddos}")
        print(f"    SQL Injection: {is_sql_injection}")
        print(f"    Port Scan: {is_port_scan}")
        print(f"    Web Attack: {is_web_attack}")
        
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
        elif is_ftp_attack:
            features[3] = 2000   # High packet count for brute force
        elif is_sql_injection:
            features[3] = 800    # Medium packet count for web attacks
        elif is_web_attack:
            features[3] = 600    # Medium packet count for web attacks
        else:
            features[3] = 100    # Low packet count for normal traffic
        
        # Total Backward packets
        features[4] = features[3] * 0.3
        
        # Total Length of Fwd packets
        if is_ddos:
            features[5] = 12000  # Large packets for DDoS
        elif is_sql_injection:
            features[5] = 8000   # Large packets for database attacks
        elif is_web_attack:
            features[5] = 3000   # Medium packets for web attacks
        else:
            features[5] = 1000   # Default packet size
        
        # Total Length of Bwd packets
        features[6] = features[5] * 0.4
        
        # Fwd packet length statistics
        if is_ddos:
            features[7] = 0.3    # Fwd packet length max (smaller packets for DDoS)
            features[8] = 0.02   # Fwd packet length min
            features[9] = 0.1    # Fwd packet length mean
        elif is_port_scan:
            features[7] = 0.4    # Fwd packet length max
            features[8] = 0.05   # Fwd packet length min
            features[9] = 0.15   # Fwd packet length mean
        elif is_sql_injection:
            features[7] = 0.8    # Fwd packet length max
            features[8] = 0.2    # Fwd packet length min
            features[9] = 0.6    # Fwd packet length mean
        else:
            features[7] = 0.6    # Fwd packet length max
            features[8] = 0.2    # Fwd packet length min
            features[9] = 0.4    # Fwd packet length mean
        
        # Destination port and flow characteristics
        if is_ftp_attack:
            features[10] = 21    # FTP port
            features[11] = 0.8   # Flow bytes/s
        elif is_web_attack or is_sql_injection:
            features[10] = 80    # HTTP port
            features[11] = 0.7   # Flow bytes/s
        elif is_ddos:
            features[10] = 80    # HTTP port
            features[11] = 0.95  # Very high flow rate
        elif is_port_scan:
            features[10] = 443   # Default port
            features[11] = 0.6   # Medium flow rate
        else:
            features[10] = 443   # Default HTTPS port
            features[11] = 0.5   # Default flow rate
        
        # Flow packets/s
        if is_ddos:
            features[12] = 0.98  # Very high packet rate for DoS
        elif is_port_scan:
            features[12] = 0.85  # High packet rate for scanning
        elif is_ftp_attack:
            features[12] = 0.8   # High packet rate for brute force
        elif is_sql_injection:
            features[12] = 0.5   # Medium packet rate for web attacks
        else:
            features[12] = 0.3   # Low packet rate for normal traffic
        
        # Flow IAT statistics
        if is_ddos:
            features[13] = 0.02  # Very low IAT mean
            features[14] = 0.05  # Very low IAT std
        elif is_port_scan:
            features[13] = 0.05  # Very low IAT mean
            features[14] = 0.1   # Very low IAT std
        elif rule_level >= 15:
            features[13] = 0.1   # Low IAT mean
            features[14] = 0.2   # Low IAT std
        elif rule_level >= 10:
            features[13] = 0.3   # Medium IAT mean
            features[14] = 0.4   # Medium IAT std
        else:
            features[13] = 0.6   # High IAT mean
            features[14] = 0.5   # High IAT std
        
        # Enhanced features for specific attack types
        if is_ddos:
            features[15] = 0.02  # Fwd IAT min
            features[16] = 0.05  # Fwd IAT max
            features[17] = 0.03  # Fwd IAT std
            features[18] = 0.02  # Bwd IAT min
            features[19] = 0.05  # Bwd IAT max
            features[20] = 0.03  # Bwd IAT std
        elif is_port_scan:
            features[15] = 0.05  # Fwd IAT min
            features[16] = 0.1   # Fwd IAT max
            features[17] = 0.08  # Fwd IAT std
            features[18] = 0.1   # Bwd IAT min
            features[19] = 0.2   # Bwd IAT max
            features[20] = 0.15  # Bwd IAT std
        elif is_sql_injection:
            features[15] = 0.2   # Fwd IAT min
            features[16] = 0.4   # Fwd IAT max
            features[17] = 0.3   # Fwd IAT std
            features[18] = 0.3   # Bwd IAT min
            features[19] = 0.6   # Bwd IAT max
            features[20] = 0.45  # Bwd IAT std
        else:
            features[15] = 0.1   # Fwd IAT min
            features[16] = 0.3   # Fwd IAT max
            features[17] = 0.2   # Fwd IAT std
            features[18] = 0.2   # Bwd IAT min
            features[19] = 0.4   # Bwd IAT max
            features[20] = 0.3   # Bwd IAT std
        
        # Fill remaining features
        for i in range(21, 78):
            if i < 36:
                features[i] = features[i-21] * 0.1
            elif i < 51:
                features[i] = features[i-36] * 2.0
            elif i < 66:
                features[i] = features[i-51] * 0.2
            else:
                features[i] = features[i-66]
        
    except Exception as e:
        print(f"Error in feature extraction: {e}")
        features = np.zeros(78)
    
    return features

if __name__ == "__main__":
    test_cicids_model()
