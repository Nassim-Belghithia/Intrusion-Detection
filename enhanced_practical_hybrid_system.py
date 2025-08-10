# -*- coding: utf-8 -*-
"""
Enhanced Practical Hybrid Wazuh Intrusion Detection System
Uses enhanced feature extraction to improve CICIDS-2017 model accuracy
while maintaining the same 8-column Wazuh log input format.
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import re
import json
from enhanced_wazuh_feature_extractor import EnhancedWazuhFeatureExtractor

class EnhancedPracticalHybridWazuhSystem:
    def __init__(self):
        """Initialize the enhanced hybrid system with both models"""
        self.models = self._load_models()
        self.enhanced_extractor = EnhancedWazuhFeatureExtractor()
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
        """Extract features from Wazuh log entry (unchanged)"""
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
            
            # Severity levels
            if rule_level >= 10:
                features[self.wazuh_feature_columns.index('severity_high')] = 1
            elif rule_level >= 5:
                features[self.wazuh_feature_columns.index('severity_medium')] = 1
            else:
                features[self.wazuh_feature_columns.index('severity_low')] = 1
        except:
            pass
        
        # MITRE technique features
        mitre_technique = log_entry.get('rule.mitre.technique', '')
        if mitre_technique:
            features[self.wazuh_feature_columns.index('has_mitre_technique')] = 1
            features[self.wazuh_feature_columns.index('mitre_technique_count')] = 1
        
        # Agent encoding
        try:
            agent_name = log_entry.get('agent.name', '')
            if agent_name:
                agent_encoded = self.models['wazuh']['agent_encoder'].transform([agent_name])[0]
                features[self.wazuh_feature_columns.index('agent_name_encoded')] = agent_encoded
        except:
            pass
        
        # Tactic encoding
        try:
            tactic = log_entry.get('rule.mitre.tactic', '')
            if tactic:
                tactic_encoded = self.models['wazuh']['tactic_encoder'].transform([tactic])[0]
                features[self.wazuh_feature_columns.index('tactic_encoded')] = tactic_encoded
        except:
            pass
        
        # Keyword-based features
        description = str(log_entry.get('rule.description', '')).lower()
        for keyword in ['attack', 'brute', 'force', 'password', 'login', 'failed', 'successful', 
                       'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan', 
                       'port', 'connection', 'network', 'firewall', 'access', 'denied', 
                       'authentication', 'authorization', 'session', 'timeout', 'error', 
                       'ssh', 'web', 'database', 'admin', 'privilege', 'escalation', 
                       'container', 'docker', 'kubernetes', 'process', 'injection', 
                       'file', 'system', 'permission', 'group', 'domain', 'service']:
            if keyword in description:
                features[self.wazuh_feature_columns.index(f'keyword_{keyword}')] = 1
        
        return features
    
    def _extract_enhanced_cicids_features(self, log_entry):
        """Extract enhanced CICIDS features using the enhanced extractor"""
        return self.enhanced_extractor.extract_cicids_features(log_entry)
    
    def predict_single_log(self, log_entry):
        """
        Predict attack type for a single Wazuh log entry using enhanced feature extraction
        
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
            
            # Get enhanced CICIDS prediction
            cicids_features = self._extract_enhanced_cicids_features(log_entry)
            cicids_features = cicids_features.reshape(1, -1)
            cicids_features_scaled = self.models['cicids']['scaler'].transform(cicids_features)
            
            cicids_prediction = self.models['cicids']['model'].predict(cicids_features_scaled)
            cicids_probabilities = self.models['cicids']['model'].predict_proba(cicids_features_scaled)
            
            cicids_attack_type = self.models['cicids']['encoder'].inverse_transform(cicids_prediction)[0]
            cicids_confidence = max(cicids_probabilities[0])
            
            # Get all CICIDS classes and probabilities
            all_cicids_classes = self.models['cicids']['encoder'].classes_
            
            # Intelligent weight calculation based on attack characteristics
            rule_level = float(log_entry.get('rule.level', 0))
            description = str(log_entry.get('rule.description', '')).lower()
            technique = str(log_entry.get('rule.mitre.technique', '')).lower()
            
            # Determine if this is a network-based attack (better for CICIDS) or log-based (better for Wazuh)
            is_network_attack = any(keyword in description.lower() for keyword in [
                'network', 'connection', 'port', 'scan', 'ddos', 'brute force', 'injection'
            ])
            
            is_high_severity = rule_level >= 10
            has_mitre_technique = bool(log_entry.get('rule.mitre.technique'))
            
            # Calculate weights
            if is_network_attack and is_high_severity:
                cicids_weight = 0.7
                wazuh_weight = 0.3
            elif is_network_attack:
                cicids_weight = 0.6
                wazuh_weight = 0.4
            elif has_mitre_technique and is_high_severity:
                wazuh_weight = 0.7
                cicids_weight = 0.3
            elif has_mitre_technique:
                wazuh_weight = 0.6
                cicids_weight = 0.4
            else:
                # Default balanced weights
                wazuh_weight = 0.5
                cicids_weight = 0.5
            
            # Improved confidence calculation using probability combination
            # Combine probabilities instead of just taking the weighted max
            combined_confidence = (wazuh_confidence * wazuh_weight + cicids_confidence * cicids_weight)
            
            # Determine final prediction based on combined confidence and individual strengths
            if is_network_attack and cicids_confidence > 0.6:
                final_prediction = cicids_attack_type
                final_confidence = combined_confidence
                primary_model = 'CICIDS'
            elif has_mitre_technique and wazuh_confidence > 0.6:
                final_prediction = wazuh_attack_type
                final_confidence = combined_confidence
                primary_model = 'Wazuh'
            else:
                # Use the model with higher confidence
                if wazuh_confidence > cicids_confidence:
                    final_prediction = wazuh_attack_type
                    final_confidence = combined_confidence
                    primary_model = 'Wazuh'
                else:
                    final_prediction = cicids_attack_type
                    final_confidence = combined_confidence
                    primary_model = 'CICIDS'
            
            # Enhanced result with feature analysis
            result = {
                'final_prediction': final_prediction,
                'final_confidence': final_confidence,
                'primary_model': primary_model,
                'wazuh_weight': wazuh_weight,
                'cicids_weight': cicids_weight,
                'wazuh_prediction': {
                    'attack_type': wazuh_attack_type,
                    'confidence': wazuh_confidence,
                    'probabilities': wazuh_probabilities[0].tolist()
                },
                'cicids_prediction': {
                    'attack_type': cicids_attack_type,
                    'confidence': cicids_confidence,
                    'probabilities': cicids_probabilities[0].tolist(),
                    'all_classes': all_cicids_classes.tolist()
                },
                'feature_analysis': {
                    'wazuh_features_count': len(wazuh_features[0]),
                    'cicids_features_count': len(cicids_features[0]),
                    'detected_attack_type': self.enhanced_extractor._detect_attack_type(log_entry),
                    'rule_level': rule_level,
                    'is_network_attack': is_network_attack,
                    'is_high_severity': is_high_severity,
                    'has_mitre_technique': has_mitre_technique
                }
            }
            
            return result
            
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
        if self.models is None:
            return [{"error": "Models not loaded"} for _ in log_entries]
        
        results = []
        for log_entry in log_entries:
            result = self.predict_single_log(log_entry)
            results.append(result)
        
        return results
    
    def get_system_info(self):
        """Get information about the enhanced system"""
        return {
            'system_type': 'Enhanced Practical Hybrid Wazuh System',
            'wazuh_features': len(self.wazuh_feature_columns),
            'cicids_features': 78,
            'enhanced_extraction': True,
            'models_loaded': self.models is not None,
            'feature_extractor': 'EnhancedWazuhFeatureExtractor'
        }
    
    def analyze_feature_importance(self, log_entry):
        """Analyze which features contributed most to the prediction"""
        try:
            # Extract features
            wazuh_features = self._extract_wazuh_features(log_entry)
            cicids_features = self._extract_enhanced_cicids_features(log_entry)
            
            # Get attack type detection
            detected_attack = self.enhanced_extractor._detect_attack_type(log_entry)
            
            # Analyze Wazuh features
            wazuh_analysis = {}
            for i, (col, val) in enumerate(zip(self.wazuh_feature_columns, wazuh_features)):
                if val > 0:
                    wazuh_analysis[col] = val
            
            # Analyze CICIDS features
            cicids_analysis = {}
            top_features = np.argsort(np.abs(cicids_features))[-10:]  # Top 10 features
            for idx in top_features:
                feature_name = self.enhanced_extractor.get_feature_description(idx)
                cicids_analysis[feature_name] = cicids_features[idx]
            
            return {
                'detected_attack_type': detected_attack,
                'wazuh_key_features': wazuh_analysis,
                'cicids_key_features': cicids_analysis,
                'feature_counts': {
                    'wazuh': len(wazuh_features),
                    'cicids': len(cicids_features)
                }
            }
            
        except Exception as e:
            return {"error": f"Feature analysis failed: {str(e)}"}
