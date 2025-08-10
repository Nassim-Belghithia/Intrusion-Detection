# -*- coding: utf-8 -*-
"""
Final Wazuh Model Fine-tuning - Complete Process
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import time
import re

def extract_features_from_wazuh_logs(df):
    """Extract numerical features from Wazuh structured logs"""
    print("Extracting features from Wazuh logs...")
    
    df_processed = df.copy()
    
    # Time-based features
    print("Extracting time-based features...")
    df_processed['timestamp'] = pd.to_datetime(df_processed['timestamp'], errors='coerce')
    df_processed['hour'] = df_processed['timestamp'].dt.hour
    df_processed['day_of_week'] = df_processed['timestamp'].dt.dayofweek
    df_processed['month'] = df_processed['timestamp'].dt.month
    df_processed['is_weekend'] = df_processed['day_of_week'].isin([5, 6]).astype(int)
    df_processed['is_business_hour'] = ((df_processed['hour'] >= 9) & (df_processed['hour'] <= 17)).astype(int)
    
    # Agent-based features
    print("Extracting agent-based features...")
    df_processed['agent_count'] = df_processed.groupby('timestamp')['agent.name'].transform('count')
    df_processed['unique_agents'] = df_processed.groupby('timestamp')['agent.name'].transform('nunique')
    
    # Rule-based features
    print("Extracting rule-based features...")
    df_processed['rule_level_numeric'] = pd.to_numeric(df_processed['rule.level'], errors='coerce').fillna(0)
    df_processed['rule_id_numeric'] = pd.to_numeric(df_processed['rule.id'], errors='coerce').fillna(0)
    
    # MITRE ATT&CK technique features
    print("Extracting MITRE ATT&CK features...")
    df_processed['mitre_technique_count'] = df_processed['rule.mitre.technique'].str.count(r'\[').fillna(0)
    df_processed['has_mitre_technique'] = df_processed['rule.mitre.technique'].notna().astype(int)
    
    # Text-based features
    print("Extracting text-based features...")
    df_processed['rule_description_clean'] = df_processed['rule.description'].fillna('').astype(str)
    df_processed['rule_description_clean'] = df_processed['rule_description_clean'].str.lower()
    df_processed['rule_description_clean'] = df_processed['rule_description_clean'].str.replace(r'[^\w\s]', '', regex=True)
    
    # Security keywords
    security_keywords = [
        'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
        'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
        'port', 'connection', 'network', 'firewall', 'access', 'denied',
        'authentication', 'authorization', 'session', 'timeout', 'error'
    ]
    
    for keyword in security_keywords:
        df_processed[f'keyword_{keyword}'] = df_processed['rule_description_clean'].str.contains(keyword).astype(int)
    
    # Categorical encoding
    print("Encoding categorical features...")
    agent_encoder = LabelEncoder()
    df_processed['agent_name_encoded'] = agent_encoder.fit_transform(df_processed['agent.name'].fillna('unknown'))
    
    tactic_encoder = LabelEncoder()
    df_processed['tactic_encoded'] = tactic_encoder.fit_transform(df_processed['rule.mitre.tactic'].fillna('unknown'))
    
    # Create target variable
    print("Creating target variable...")
    def classify_attack(technique_str):
        if pd.isna(technique_str):
            return 'normal'
        
        technique_str = str(technique_str).lower()
        
        if 'brute force' in technique_str or 'password' in technique_str:
            return 'brute_force'
        elif 'valid accounts' in technique_str:
            return 'privilege_escalation'
        elif 'container' in technique_str or 'administration' in technique_str:
            return 'system_administration'
        elif 'account manipulation' in technique_str:
            return 'account_manipulation'
        elif 'persistence' in technique_str:
            return 'persistence'
        elif 'defense evasion' in technique_str:
            return 'defense_evasion'
        elif 'credential access' in technique_str:
            return 'credential_access'
        elif 'discovery' in technique_str:
            return 'discovery'
        elif 'lateral movement' in technique_str:
            return 'lateral_movement'
        elif 'collection' in technique_str:
            return 'collection'
        elif 'command and control' in technique_str:
            return 'command_control'
        elif 'exfiltration' in technique_str:
            return 'exfiltration'
        elif 'impact' in technique_str:
            return 'impact'
        else:
            return 'suspicious_activity'
    
    df_processed['attack_type'] = df_processed['rule.mitre.technique'].apply(classify_attack)
    
    # Select features
    feature_columns = [
        'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour',
        'agent_count', 'unique_agents', 'rule_level_numeric', 'rule_id_numeric',
        'mitre_technique_count', 'has_mitre_technique', 'agent_name_encoded', 'tactic_encoded'
    ]
    
    keyword_features = [col for col in df_processed.columns if col.startswith('keyword_')]
    feature_columns.extend(keyword_features)
    
    print(f"Total features extracted: {len(feature_columns)}")
    
    return df_processed, feature_columns, agent_encoder, tactic_encoder

def balance_dataset(X, y, max_samples_per_class=1000, min_samples_per_class=10):
    """Balance the dataset"""
    unique_classes = np.unique(y)
    balanced_X = []
    balanced_y = []
    
    for class_label in unique_classes:
        class_indices = np.where(y == class_label)[0]
        
        if len(class_indices) < min_samples_per_class:
            print(f"Skipping class {class_label} with only {len(class_indices)} samples")
            continue
            
        n_samples = min(len(class_indices), max_samples_per_class)
        selected_indices = np.random.choice(class_indices, n_samples, replace=False)
        balanced_X.append(X[selected_indices])
        balanced_y.append(y[selected_indices])
    
    return np.vstack(balanced_X), np.hstack(balanced_y)

def create_usage_example(feature_columns):
    """Create a complete usage example for the fine-tuned model"""
    usage_code = f'''# -*- coding: utf-8 -*-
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
    description = re.sub(r'[^\\w\\s]', '', description)
    
    security_keywords = [
        'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
        'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
        'port', 'connection', 'network', 'firewall', 'access', 'denied',
        'authentication', 'authorization', 'session', 'timeout', 'error'
    ]
    
    for i, keyword in enumerate(security_keywords):
        if f'keyword_{{keyword}}' in feature_columns:
            features[feature_columns.index(f'keyword_{{keyword}}')] = 1 if keyword in description else 0
    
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
    
    return {{
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': encoder.classes_
    }}

# Example usage
if __name__ == "__main__":
    # Load the fine-tuned model
    model, scaler, encoder, agent_encoder, tactic_encoder = load_wazuh_model()
    
    # Example log entry (you would replace this with real Wazuh log data)
    sample_log = {{
        'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
        'agent.name': 'wazuh-agent',
        'rule.mitre.id': 'T1110',
        'rule.mitre.tactic': 'Credential Access',
        'rule.description': 'Multiple failed login attempts detected',
        'rule.level': '12',
        'rule.id': '5551',
        'rule.mitre.technique': '["Brute Force"]'
    }}
    
    # Predict attack type
    result = predict_wazuh_attack(model, scaler, encoder, sample_log, 
                                {feature_columns}, agent_encoder, tactic_encoder)
    print(f"Predicted Attack: {{result['attack_type']}}")
    print(f"Confidence: {{result['confidence']:.3f}}")
    print(f"All class probabilities:")
    for i, (class_name, prob) in enumerate(zip(result['all_classes'], result['probabilities'])):
        print(f"  {{class_name}}: {{prob:.3f}}")
'''
    
    with open('use_wazuh_fine_tuned_model_example.py', 'w') as f:
        f.write(usage_code)
    
    print("Usage example created: use_wazuh_fine_tuned_model_example.py")

def main():
    print("=== Final Wazuh Model Fine-tuning ===")
    
    try:
        # Load dataset
        print("Loading Wazuh logs dataset...")
        wazuh_df = pd.read_csv('cleaned_structured_wazuh_logs.csv', on_bad_lines='skip')
        print(f"Dataset shape: {wazuh_df.shape}")
        
        # Extract features
        df_processed, feature_columns, agent_encoder, tactic_encoder = extract_features_from_wazuh_logs(wazuh_df)
        
        # Prepare data
        X = df_processed[feature_columns].values
        y = df_processed['attack_type'].values
        
        print(f"Feature matrix shape: {X.shape}")
        print(f"Target distribution:")
        print(pd.Series(y).value_counts())
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        
        # Encode labels
        label_encoder = LabelEncoder()
        y_encoded = label_encoder.fit_transform(y)
        
        print(f"Encoded labels: {label_encoder.classes_}")
        
        # Balance dataset
        X_balanced, y_balanced = balance_dataset(X, y_encoded, max_samples_per_class=1000, min_samples_per_class=10)
        
        print(f"Balanced dataset shape: {X_balanced.shape}")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_balanced, y_balanced, test_size=0.3, random_state=42, stratify=y_balanced
        )
        
        # Scale features
        scaler = MinMaxScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # Load and fine-tune model
        print("Loading best model (Gradient Boosting)...")
        best_model = joblib.load('multiclass_model_gradient_boosting.joblib')
        
        print("Fine-tuning the model...")
        start_time = time.time()
        best_model.fit(X_train_scaled, y_train)
        training_time = time.time() - start_time
        
        # Evaluate
        y_pred = best_model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"Fine-tuned Model Accuracy: {accuracy:.4f}")
        print(f"Training Time: {training_time:.2f} seconds")
        
        # Print classification report
        actual_classes = np.unique(np.concatenate([y_test, y_pred]))
        actual_class_names = [label_encoder.classes_[i] for i in actual_classes]
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=actual_class_names))
        
        # Save model and components
        print("Saving fine-tuned model...")
        joblib.dump(best_model, 'wazuh_fine_tuned_model.joblib')
        joblib.dump(scaler, 'wazuh_fine_tuned_scaler.joblib')
        joblib.dump(label_encoder, 'wazuh_fine_tuned_encoder.joblib')
        joblib.dump(agent_encoder, 'wazuh_agent_encoder.joblib')
        joblib.dump(tactic_encoder, 'wazuh_tactic_encoder.joblib')
        
        # Save feature information
        with open('wazuh_fine_tuned_model_info.txt', 'w') as f:
            f.write("Fine-tuned Wazuh Intrusion Detection Model Results\n")
            f.write("=" * 50 + "\n")
            f.write(f"Model: Gradient Boosting (Fine-tuned)\n")
            f.write(f"Accuracy: {accuracy:.4f}\n")
            f.write(f"Training Time: {training_time:.2f} seconds\n")
            f.write(f"Number of Features: {len(feature_columns)}\n")
            f.write(f"Classes: {label_encoder.classes_.tolist()}\n")
            f.write(f"Feature Columns: {feature_columns}\n")
        
        # Create usage example
        create_usage_example(feature_columns)
        
        print("\nFine-tuning completed successfully!")
        print("Files saved:")
        print("- wazuh_fine_tuned_model.joblib")
        print("- wazuh_fine_tuned_scaler.joblib")
        print("- wazuh_fine_tuned_encoder.joblib")
        print("- wazuh_agent_encoder.joblib")
        print("- wazuh_tactic_encoder.joblib")
        print("- wazuh_fine_tuned_model_info.txt")
        print("- use_wazuh_fine_tuned_model_example.py")
        
        return True
        
    except Exception as e:
        print(f"Error during fine-tuning: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = main()
    if success:
        print("\n🎉 Fine-tuning process completed successfully!")
        print("You can now use the fine-tuned model with Wazuh logs.")
    else:
        print("\n❌ Fine-tuning failed. Please check the error messages above.")
