# -*- coding: utf-8 -*-
"""
Complete Wazuh Model Fine-tuning
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import time

def extract_features_from_wazuh_logs(df):
    """Extract numerical features from Wazuh structured logs"""
    print("Extracting features from Wazuh logs...")
    
    df_processed = df.copy()
    
    # Time-based features
    df_processed['timestamp'] = pd.to_datetime(df_processed['timestamp'], errors='coerce')
    df_processed['hour'] = df_processed['timestamp'].dt.hour
    df_processed['day_of_week'] = df_processed['timestamp'].dt.dayofweek
    df_processed['month'] = df_processed['timestamp'].dt.month
    df_processed['is_weekend'] = df_processed['day_of_week'].isin([5, 6]).astype(int)
    df_processed['is_business_hour'] = ((df_processed['hour'] >= 9) & (df_processed['hour'] <= 17)).astype(int)
    
    # Agent-based features
    df_processed['agent_count'] = df_processed.groupby('timestamp')['agent.name'].transform('count')
    df_processed['unique_agents'] = df_processed.groupby('timestamp')['agent.name'].transform('nunique')
    
    # Rule-based features
    df_processed['rule_level_numeric'] = pd.to_numeric(df_processed['rule.level'], errors='coerce').fillna(0)
    df_processed['rule_id_numeric'] = pd.to_numeric(df_processed['rule.id'], errors='coerce').fillna(0)
    
    # MITRE ATT&CK technique features
    df_processed['mitre_technique_count'] = df_processed['rule.mitre.technique'].str.count(r'\[').fillna(0)
    df_processed['has_mitre_technique'] = df_processed['rule.mitre.technique'].notna().astype(int)
    
    # Text-based features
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
    agent_encoder = LabelEncoder()
    df_processed['agent_name_encoded'] = agent_encoder.fit_transform(df_processed['agent.name'].fillna('unknown'))
    
    tactic_encoder = LabelEncoder()
    df_processed['tactic_encoded'] = tactic_encoder.fit_transform(df_processed['rule.mitre.tactic'].fillna('unknown'))
    
    # Create target variable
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

def main():
    print("=== Complete Wazuh Model Fine-tuning ===")
    
    # Load dataset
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
    
    print("Fine-tuning completed successfully!")
    print("Files saved:")
    print("- wazuh_fine_tuned_model.joblib")
    print("- wazuh_fine_tuned_scaler.joblib")
    print("- wazuh_fine_tuned_encoder.joblib")
    print("- wazuh_agent_encoder.joblib")
    print("- wazuh_tactic_encoder.joblib")
    print("- wazuh_fine_tuned_model_info.txt")

if __name__ == "__main__":
    main()
