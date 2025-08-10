# -*- coding: utf-8 -*-
"""
Hybrid Wazuh Intrusion Detection System
Combines the improved fine-tuned Wazuh model with the original CICIDS-2017 model
for comprehensive intrusion detection capabilities.
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import GradientBoostingClassifier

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

def extract_wazuh_features(log_entry, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder):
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
        
        # Flow IAT min and max
        features[15] = features[13] * 0.1  # IAT min
        features[16] = features[13] * 2.0  # IAT max
        
        # Flow IAT std
        features[17] = features[14]
        
        # Flow bytes/s (already set at index 11)
        features[18] = features[11]
        
        # Flow packets/s (already set at index 12)
        features[19] = features[12]
        
        # Flow bytes/s min and max
        features[20] = features[11] * 0.1  # Flow bytes/s min
        features[21] = features[11] * 2.0  # Flow bytes/s max
        
        # Flow packets/s min and max
        features[22] = features[12] * 0.1  # Flow packets/s min
        features[23] = features[12] * 2.0  # Flow packets/s max
        
        # Flow bytes/s std
        features[24] = features[11] * 0.3
        
        # Flow packets/s std
        features[25] = features[12] * 0.3
        
        # Flow duration (already set at index 2)
        features[26] = features[2]
        
        # Flow duration min and max
        features[27] = features[2] * 0.1  # Flow duration min
        features[28] = features[2] * 2.0  # Flow duration max
        
        # Flow duration std
        features[29] = features[2] * 0.2
        
        # Total Fwd packets (already set at index 3)
        features[30] = features[3]
        
        # Total Fwd packets min and max
        features[31] = features[3] * 0.1  # Total Fwd packets min
        features[32] = features[3] * 2.0  # Total Fwd packets max
        
        # Total Fwd packets std
        features[33] = features[3] * 0.2
        
        # Total Backward packets (already set at index 4)
        features[34] = features[4]
        
        # Total Backward packets min and max
        features[35] = features[4] * 0.1  # Total Backward packets min
        features[36] = features[4] * 2.0  # Total Backward packets max
        
        # Total Backward packets std
        features[37] = features[4] * 0.2
        
        # Total Length of Fwd packets (already set at index 5)
        features[38] = features[5]
        
        # Total Length of Fwd packets min and max
        features[39] = features[5] * 0.1  # Total Length of Fwd packets min
        features[40] = features[5] * 2.0  # Total Length of Fwd packets max
        
        # Total Length of Fwd packets std
        features[41] = features[5] * 0.2
        
        # Total Length of Bwd packets (already set at index 6)
        features[42] = features[6]
        
        # Total Length of Bwd packets min and max
        features[43] = features[6] * 0.1  # Total Length of Bwd packets min
        features[44] = features[6] * 2.0  # Total Length of Bwd packets max
        
        # Total Length of Bwd packets std
        features[45] = features[6] * 0.2
        
        # Fwd packet length max (already set at index 7)
        features[46] = features[7]
        
        # Fwd packet length min (already set at index 8)
        features[47] = features[8]
        
        # Fwd packet length mean (already set at index 9)
        features[48] = features[9]
        
        # Fwd packet length std
        features[49] = (features[7] - features[8]) / 3
        
        # Bwd packet length max, min, mean, std
        features[50] = features[7] * 0.8  # Bwd packet length max
        features[51] = features[8] * 0.8  # Bwd packet length min
        features[52] = features[9] * 0.8  # Bwd packet length mean
        features[53] = features[49] * 0.8  # Bwd packet length std
        
        # Flow bytes/s (already set at index 11)
        features[54] = features[11]
        
        # Flow packets/s (already set at index 12)
        features[55] = features[12]
        
        # Flow IAT mean (already set at index 13)
        features[56] = features[13]
        
        # Flow IAT std (already set at index 14)
        features[57] = features[14]
        
        # Flow IAT min (already set at index 15)
        features[58] = features[15]
        
        # Flow IAT max (already set at index 16)
        features[59] = features[16]
        
        # Flow IAT std (already set at index 17)
        features[60] = features[17]
        
        # Flow bytes/s (already set at index 18)
        features[61] = features[18]
        
        # Flow packets/s (already set at index 19)
        features[62] = features[19]
        
        # Flow bytes/s min (already set at index 20)
        features[63] = features[20]
        
        # Flow bytes/s max (already set at index 21)
        features[64] = features[21]
        
        # Flow packets/s min (already set at index 22)
        features[65] = features[22]
        
        # Flow packets/s max (already set at index 23)
        features[66] = features[23]
        
        # Flow bytes/s std (already set at index 24)
        features[67] = features[24]
        
        # Flow packets/s std (already set at index 25)
        features[68] = features[25]
        
        # Flow duration (already set at index 26)
        features[69] = features[26]
        
        # Flow duration min (already set at index 27)
        features[70] = features[27]
        
        # Flow duration max (already set at index 28)
        features[71] = features[28]
        
        # Flow duration std (already set at index 29)
        features[72] = features[29]
        
        # Total Fwd packets (already set at index 30)
        features[73] = features[30]
        
        # Total Fwd packets min (already set at index 31)
        features[74] = features[31]
        
        # Total Fwd packets max (already set at index 32)
        features[75] = features[32]
        
        # Total Fwd packets std (already set at index 33)
        features[76] = features[33]
        
        # Total Backward packets (already set at index 34)
        features[77] = features[34]
        
    except Exception as e:
        # If extraction fails, use more realistic default values
        # These defaults are based on typical network flow characteristics
        features = np.array([
            0.5, 0.5, 100000, 100, 30, 1000, 400, 0.6, 0.2, 0.4, 443, 0.5, 0.3, 0.6, 0.5,
            0.06, 1.2, 0.5, 0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000,
            100, 10, 200, 20, 30, 3, 60, 6, 1000, 100, 2000, 200, 400, 40, 800, 80,
            0.6, 0.2, 0.4, 0.13, 0.48, 0.16, 0.32, 0.11, 0.5, 0.3, 0.6, 0.5, 0.06, 1.2, 0.5,
            0.5, 0.3, 0.05, 1.0, 0.03, 0.6, 0.15, 0.09, 100000, 10000, 200000, 20000, 100, 10, 200, 20, 30
        ])
    
    return features

def predict_with_wazuh_model(log_entry, models):
    """Get prediction from Wazuh fine-tuned model"""
    wazuh_components = models['wazuh']
    
    # Wazuh feature columns
    feature_columns = ['hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 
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
                      'keyword_group', 'keyword_domain', 'keyword_service']
    
    # Extract features
    features = extract_wazuh_features(log_entry, feature_columns, 
                                    wazuh_components['agent_encoder'], 
                                    wazuh_components['agent_type_encoder'], 
                                    wazuh_components['tactic_encoder'])
    
    # Ensure data is 2D
    if features.ndim == 1:
        features = features.reshape(1, -1)
    
    # Apply feature selection
    features_selected = wazuh_components['feature_selector'].transform(features)
    
    # Scale the data
    features_scaled = wazuh_components['scaler'].transform(features_selected)
    
    # Make prediction
    prediction_encoded = wazuh_components['model'].predict(features_scaled)
    prediction_prob = wazuh_components['model'].predict_proba(features_scaled)
    
    # Decode the prediction
    attack_type = wazuh_components['encoder'].inverse_transform(prediction_encoded)[0]
    confidence = max(prediction_prob[0])
    
    return {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': wazuh_components['encoder'].classes_
    }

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

def hybrid_predict(log_entry, models, wazuh_weight=0.6, cicids_weight=0.4):
    """
    Make hybrid prediction combining both models
    
    Args:
        log_entry: Wazuh log entry
        models: Dictionary containing both model components
        wazuh_weight: Weight for Wazuh model prediction (default: 0.6)
        cicids_weight: Weight for CICIDS model prediction (default: 0.4)
    """
    
    # Get predictions from both models
    wazuh_result = predict_with_wazuh_model(log_entry, models)
    cicids_result = predict_with_cicids_model(log_entry, models)
    
    # Analyze the log entry to determine which model should have more influence
    technique_str = str(log_entry.get('rule.mitre.technique', '')).lower()
    description = str(log_entry.get('rule.description', '')).lower()
    rule_level = float(log_entry.get('rule.level', 0))
    
    # Adjust base weights based on attack type characteristics
    if any(keyword in description.lower() for keyword in ['ddos', 'dos', 'bot', 'portscan', 'ftp', 'ssh']):
        # For network-based attacks, give more weight to CICIDS model
        wazuh_weight = 0.4
        cicids_weight = 0.6
    elif any(keyword in technique_str.lower() for keyword in ['brute force', 'credential', 'execution']):
        # For application-level attacks, give more weight to Wazuh model
        wazuh_weight = 0.7
        cicids_weight = 0.3
    elif rule_level >= 15:
        # For critical alerts, give more weight to CICIDS model
        wazuh_weight = 0.4
        cicids_weight = 0.6
    
    # Combine predictions based on confidence and adjusted weights
    wazuh_confidence = wazuh_result['confidence']
    cicids_confidence = cicids_result['confidence']
    
    # Adjust weights based on confidence
    adjusted_wazuh_weight = wazuh_weight * wazuh_confidence
    adjusted_cicids_weight = cicids_weight * cicids_confidence
    
    # Normalize weights
    total_weight = adjusted_wazuh_weight + adjusted_cicids_weight
    adjusted_wazuh_weight /= total_weight
    adjusted_cicids_weight /= total_weight
    
    # Determine final prediction with more sophisticated logic
    if adjusted_wazuh_weight > adjusted_cicids_weight * 1.2:  # Clear Wazuh preference
        final_prediction = wazuh_result['attack_type']
        final_confidence = wazuh_result['confidence']
        primary_model = 'Wazuh Fine-tuned'
    elif adjusted_cicids_weight > adjusted_wazuh_weight * 1.2:  # Clear CICIDS preference
        final_prediction = cicids_result['attack_type']
        final_confidence = cicids_result['confidence']
        primary_model = 'CICIDS-2017'
    else:
        # Close call - use confidence as tiebreaker
        if wazuh_confidence > cicids_confidence:
            final_prediction = wazuh_result['attack_type']
            final_confidence = wazuh_result['confidence']
            primary_model = 'Wazuh Fine-tuned'
        else:
            final_prediction = cicids_result['attack_type']
            final_confidence = cicids_result['confidence']
            primary_model = 'CICIDS-2017'
    
    return {
        'final_prediction': final_prediction,
        'final_confidence': final_confidence,
        'primary_model': primary_model,
        'wazuh_prediction': wazuh_result,
        'cicids_prediction': cicids_result,
        'wazuh_weight': adjusted_wazuh_weight,
        'cicids_weight': adjusted_cicids_weight
    }

def analyze_attack_patterns(log_entry, hybrid_result):
    """Analyze attack patterns and provide detailed insights"""
    insights = []
    
    # Analyze Wazuh-specific patterns
    wazuh_pred = hybrid_result['wazuh_prediction']
    cicids_pred = hybrid_result['cicids_prediction']
    
    # Check for pattern consistency
    if wazuh_pred['attack_type'] == cicids_pred['attack_type']:
        insights.append("✅ Both models agree on attack type - High confidence prediction")
    else:
        insights.append("⚠️ Models disagree - Analyzing patterns for final decision")
    
    # Analyze MITRE techniques
    technique_str = str(log_entry.get('rule.mitre.technique', ''))
    if 'brute force' in technique_str.lower():
        insights.append("🔍 MITRE Technique: Brute Force attack pattern detected")
    if 'credential' in technique_str.lower():
        insights.append("🔍 MITRE Technique: Credential access pattern detected")
    if 'execution' in technique_str.lower():
        insights.append("🔍 MITRE Technique: Command execution pattern detected")
    
    # Analyze severity
    rule_level = float(log_entry.get('rule.level', 0))
    if rule_level >= 15:
        insights.append("🚨 CRITICAL: High severity alert - Immediate attention required")
    elif rule_level >= 10:
        insights.append("⚠️ HIGH: Elevated severity - Monitor closely")
    elif rule_level >= 7:
        insights.append("📊 MEDIUM: Moderate severity - Standard monitoring")
    else:
        insights.append("ℹ️ LOW: Low severity - Routine monitoring")
    
    # Analyze time patterns
    try:
        timestamp = pd.to_datetime(log_entry['timestamp'])
        if timestamp.hour >= 22 or timestamp.hour <= 6:
            insights.append("🌙 Night-time activity - Potentially suspicious")
        if timestamp.dayofweek in [5, 6]:
            insights.append("📅 Weekend activity - Unusual timing")
    except:
        pass
    
    return insights

# Example usage
if __name__ == "__main__":
    # Load both models
    print("Loading hybrid models...")
    models = load_hybrid_models()
    print("✅ Models loaded successfully!")
    
    # Test log entries
    # test_logs = [
    #     {
    #         'name': 'Brute Force Attack',
    #         'log': {
    #             'timestamp': 'Aug 04, 2025 @ 03:17:42.000',
    #             'agent.name': 'ubuntu-server',
    #             'rule.mitre.id': 'T1078, T1110',
    #             'rule.mitre.tactic': 'Persistence, Credential Access',
    #             'rule.description': 'Multiple failed SSH login attempts followed by a successful connection from a suspicious IP (203.0.113.45)',
    #             'rule.level': '14',
    #             'rule.id': '6620',
    #             'rule.mitre.technique': '["Valid Accounts", "Brute Force"]'
    #         }
    #     },
    #     {
    #         'name': 'Command Execution Attack',
    #         'log': {
    #             'timestamp': 'Aug 03, 2025 @ 22:45:11.000',
    #             'agent.name': 'centos-prod',
    #             'rule.mitre.id': 'T1059, T1086',
    #             'rule.mitre.tactic': 'Execution',
    #             'rule.description': 'Detected execution of encoded PowerShell commands to download external payload from malicious domain (evil.example.com)',
    #             'rule.level': '13',
    #             'rule.id': '7712',
    #             'rule.mitre.technique': '["Command and Scripting Interpreter", "PowerShell"]'
    #         }
    #     },
    #     {
    #         'name': 'Credential Dumping Attack',
    #         'log': {
    #             'timestamp': 'Aug 04, 2025 @ 09:58:29.000',
    #             'agent.name': 'debian-db',
    #             'rule.mitre.id': 'T1003.002, T1555',
    #             'rule.mitre.tactic': 'Credential Access',
    #             'rule.description': 'Access to LSASS memory detected along with suspicious browser credential dumping activity',
    #             'rule.level': '15',
    #             'rule.id': '8841',
    #             'rule.mitre.technique': '["OS Credential Dumping: LSASS Memory", "Credentials from Password Stores"]'
    #         }
    #     },
    #     {
    #         'name': 'Lateral Movement Attack',
    #         'log': {
    #             'timestamp': 'Aug 03, 2025 @ 16:12:54.000',
    #             'agent.name': 'wazuh-agent',
    #             'rule.mitre.id': 'T1021, T1105',
    #             'rule.mitre.tactic': 'Lateral Movement, Command and Control',
    #             'rule.description': 'SMB session established from compromised workstation, followed by outbound connection to known C2 server',
    #             'rule.level': '12',
    #             'rule.id': '9982',
    #             'rule.mitre.technique': '["Remote Services", "Ingress Tool Transfer"]'
    #         }
    #     },
    #     {
    #         'name': 'Denial of Service Attack',
    #         'log': {
    #             'timestamp': 'Aug 04, 2025 @ 11:21:37.000',
    #             'agent.name': 'redhat-core',
    #             'rule.mitre.id': 'T1499, T1498',
    #             'rule.mitre.tactic': 'Impact',
    #             'rule.description': 'High CPU load and network saturation detected, indicating potential Denial-of-Service and data destruction attempts',
    #             'rule.level': '16',
    #             'rule.id': '11021',
    #             'rule.mitre.technique': '["Endpoint Denial of Service", "Network Denial of Service"]'
    #         }
    #     }
    # ]
    test_logs = [
    {
        'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
        'agent.name': 'wazuh-agent',
        'rule.mitre.id': ['T1110'],
        'rule.mitre.tactic': ['Credential Access'],
        'rule.description': 'PAM: Multiple failed logins in a small period of time.',
        'rule.level': '10',
        'rule.id': '5551',
        'rule.mitre.technique': ['Brute Force']
    },
    {
        'timestamp': 'Aug 02, 2025 @ 12:24:00.000',
        'agent.name': 'debian',
        'rule.mitre.id': ['T1078'],
        'rule.mitre.tactic': ['Persistence', 'Privilege Escalation', 'Defense Evasion'],
        'rule.description': 'PAM: Login session opened.',
        'rule.level': '3',
        'rule.id': '5501',
        'rule.mitre.technique': ['Valid Accounts']
    },
    {
        'timestamp': 'Aug 02, 2025 @ 14:37:02.000',
        'agent.name': 'debian',
        'rule.mitre.id': ['T1609'],
        'rule.mitre.tactic': ['Defense Evasion'],
        'rule.description': 'PAM misconfiguration: cannot open shared object.',
        'rule.level': '4',
        'rule.id': '5553',
        'rule.mitre.technique': ['Container Administration Command']
    },
    {
        'timestamp': 'Aug 02, 2025 @ 10:14:03.000',
        'agent.name': 'centos',
        'rule.mitre.id': ['T1110.001'],
        'rule.mitre.tactic': ['Credential Access'],
        'rule.description': 'PAM: Attempt to login with an invalid user.',
        'rule.level': '5',
        'rule.id': '5504',
        'rule.mitre.technique': ['Brute Force: Password Guessing']
    }
]


    
    print("\n" + "="*80)
    print("HYBRID WAZUH INTRUSION DETECTION SYSTEM")
    print("Combining Wazuh Fine-tuned Model + CICIDS-2017 Model")
    print("="*80)
    
    for test_log in test_logs:
        print(f"\n🔍 TESTING: {test_log['name']}")
        print("-" * 60)
        
        # Get hybrid prediction
        hybrid_result = hybrid_predict(test_log['log'], models)
        
        # Analyze patterns
        insights = analyze_attack_patterns(test_log['log'], hybrid_result)
        
        # Display results
        print(f"🎯 FINAL PREDICTION: {hybrid_result['final_prediction']}")
        print(f"📊 CONFIDENCE: {hybrid_result['final_confidence']:.3f}")
        print(f"🤖 PRIMARY MODEL: {hybrid_result['primary_model']}")
        print(f"⚖️ MODEL WEIGHTS: Wazuh={hybrid_result['wazuh_weight']:.3f}, CICIDS={hybrid_result['cicids_weight']:.3f}")
        
        print("\n📋 DETAILED BREAKDOWN:")
        print("  Wazuh Model:")
        print(f"    Attack Type: {hybrid_result['wazuh_prediction']['attack_type']}")
        print(f"    Confidence: {hybrid_result['wazuh_prediction']['confidence']:.3f}")
        
        print("  CICIDS-2017 Model:")
        print(f"    Attack Type: {hybrid_result['cicids_prediction']['attack_type']}")
        print(f"    Confidence: {hybrid_result['cicids_prediction']['confidence']:.3f}")
        
        print("\n💡 INSIGHTS:")
        for insight in insights:
            print(f"    {insight}")
        
        print("\n📈 PROBABILITY DISTRIBUTIONS:")
        print("  Wazuh Classes:")
        for class_name, prob in zip(hybrid_result['wazuh_prediction']['all_classes'], 
                                  hybrid_result['wazuh_prediction']['probabilities']):
            print(f"    {class_name}: {prob:.3f}")
        
        print("  CICIDS Classes:")
        for class_name, prob in zip(hybrid_result['cicids_prediction']['all_classes'], 
                                  hybrid_result['cicids_prediction']['probabilities']):
            print(f"    {class_name}: {prob:.3f}")
        
        print("\n" + "="*60)
