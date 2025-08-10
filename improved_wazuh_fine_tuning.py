# -*- coding: utf-8 -*-
"""
Improved Wazuh Model Fine-tuning - Using Better Dataset
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.feature_selection import SelectKBest, f_classif
import time
import re
import matplotlib.pyplot as plt
import seaborn as sns

def load_enhanced_dataset():
    """Load the enhanced Wazuh dataset"""
    print("Loading enhanced Wazuh dataset...")
    df = pd.read_csv('enhanced_wazuh_dataset.csv')
    print(f"Dataset shape: {df.shape}")
    return df

def extract_improved_features(df):
    """Extract improved features from the enhanced dataset"""
    print("Extracting improved features...")
    
    df_processed = df.copy()
    
    # Time-based features (already in the dataset)
    print("Time-based features already present")
    
    # Agent-based features (already in the dataset)
    print("Agent-based features already present")
    
    # Rule-based features (already in the dataset)
    print("Rule-based features already present")
    
    # MITRE ATT&CK features (already in the dataset)
    print("MITRE ATT&CK features already present")
    
    # Additional contextual features
    print("Adding contextual features...")
    
    # Agent type classification
    def classify_agent_type(agent_name):
        agent_lower = agent_name.lower()
        if 'server' in agent_lower:
            return 'server'
        elif 'workstation' in agent_lower:
            return 'workstation'
        elif 'k8s' in agent_lower or 'kubernetes' in agent_lower:
            return 'kubernetes'
        elif 'docker' in agent_lower:
            return 'docker'
        elif 'wazuh' in agent_lower:
            return 'wazuh_agent'
        else:
            return 'other'
    
    df_processed['agent_type'] = df_processed['agent.name'].apply(classify_agent_type)
    
    # Severity classification
    df_processed['severity_high'] = (df_processed['rule_level_numeric'] >= 10).astype(int)
    df_processed['severity_medium'] = ((df_processed['rule_level_numeric'] >= 7) & 
                                     (df_processed['rule_level_numeric'] < 10)).astype(int)
    df_processed['severity_low'] = (df_processed['rule_level_numeric'] < 7).astype(int)
    
    # Time-based patterns
    df_processed['is_morning'] = ((df_processed['hour'] >= 6) & (df_processed['hour'] <= 12)).astype(int)
    df_processed['is_afternoon'] = ((df_processed['hour'] >= 12) & (df_processed['hour'] <= 18)).astype(int)
    df_processed['is_evening'] = ((df_processed['hour'] >= 18) & (df_processed['hour'] <= 22)).astype(int)
    
    # Categorical encoding
    print("Encoding categorical features...")
    agent_encoder = LabelEncoder()
    df_processed['agent_name_encoded'] = agent_encoder.fit_transform(df_processed['agent.name'].fillna('unknown'))
    
    agent_type_encoder = LabelEncoder()
    df_processed['agent_type_encoded'] = agent_type_encoder.fit_transform(df_processed['agent_type'].fillna('unknown'))
    
    tactic_encoder = LabelEncoder()
    df_processed['tactic_encoded'] = tactic_encoder.fit_transform(df_processed['rule.mitre.tactic'].fillna('unknown'))
    
    # Select features for training
    feature_columns = [
        # Time-based features
        'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour', 'is_night',
        'is_morning', 'is_afternoon', 'is_evening',
        
        # Agent-based features
        'agent_count', 'unique_agents',
        
        # Rule-based features
        'rule_level_numeric', 'rule_id_numeric',
        
        # MITRE ATT&CK features
        'mitre_technique_count', 'has_mitre_technique',
        
        # Categorical features
        'agent_name_encoded', 'agent_type_encoded', 'tactic_encoded',
        
        # Severity features
        'severity_high', 'severity_medium', 'severity_low'
    ]
    
    # Add keyword features
    keyword_features = [col for col in df_processed.columns if col.startswith('keyword_')]
    feature_columns.extend(keyword_features)
    
    print(f"Total features extracted: {len(feature_columns)}")
    
    return df_processed, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder

def balance_dataset_improved(X, y, max_samples_per_class=1000, min_samples_per_class=50):
    """Improved dataset balancing"""
    unique_classes = np.unique(y)
    balanced_X = []
    balanced_y = []
    
    print("Balancing dataset...")
    
    for class_label in unique_classes:
        class_indices = np.where(y == class_label)[0]
        
        if len(class_indices) < min_samples_per_class:
            print(f"Skipping class {class_label} with only {len(class_indices)} samples")
            continue
        
        n_samples = min(len(class_indices), max_samples_per_class)
        selected_indices = np.random.choice(class_indices, n_samples, replace=False)
        balanced_X.append(X[selected_indices])
        balanced_y.append(y[selected_indices])
        
        print(f"Class {class_label}: {len(selected_indices)} samples")
    
    return np.vstack(balanced_X), np.hstack(balanced_y)

def select_best_features(X, y, k=30):
    """Select the best features using statistical tests"""
    print(f"Selecting top {k} features...")
    
    selector = SelectKBest(score_func=f_classif, k=min(k, X.shape[1]))
    X_selected = selector.fit_transform(X, y)
    
    # Get selected feature indices
    selected_indices = selector.get_support(indices=True)
    
    print(f"Selected {len(selected_indices)} features")
    
    return X_selected, selected_indices, selector

def train_multiple_models(X_train, X_test, y_train, y_test, feature_columns):
    """Train multiple models and compare performance"""
    print("Training multiple models...")
    
    models = {
        'Gradient Boosting': GradientBoostingClassifier(random_state=42, n_estimators=100),
        'Random Forest': RandomForestClassifier(random_state=42, n_estimators=100),
        'SVM': SVC(random_state=42, probability=True)
    }
    
    results = {}
    
    for name, model in models.items():
        print(f"\nTraining {name}...")
        start_time = time.time()
        
        # Train the model
        model.fit(X_train, y_train)
        training_time = time.time() - start_time
        
        # Make predictions
        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        
        # Cross-validation score
        cv_scores = cross_val_score(model, X_train, y_train, cv=5)
        cv_mean = cv_scores.mean()
        cv_std = cv_scores.std()
        
        results[name] = {
            'model': model,
            'accuracy': accuracy,
            'training_time': training_time,
            'cv_mean': cv_mean,
            'cv_std': cv_std,
            'predictions': y_pred,
            'probabilities': y_prob
        }
        
        print(f"{name} - Accuracy: {accuracy:.4f}, CV: {cv_mean:.4f} (+/- {cv_std*2:.4f})")
        print(f"Training time: {training_time:.2f} seconds")
    
    return results

def create_usage_example_improved(feature_columns, selected_indices):
    """Create an improved usage example"""
    usage_code = f'''# -*- coding: utf-8 -*-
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
    description = re.sub(r'[^\\w\\s]', '', description)
    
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
        if f'keyword_{{keyword}}' in feature_columns:
            features[feature_columns.index(f'keyword_{{keyword}}')] = 1 if keyword in description else 0
    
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
    
    return {{
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_prob[0],
        'all_classes': encoder.classes_
    }}

# Example usage
if __name__ == "__main__":
    # Load the improved model
    model, scaler, encoder, agent_encoder, agent_type_encoder, tactic_encoder, feature_selector = load_improved_wazuh_model()
    
    # Example log entries for different attack types
    test_logs = [
        {{
            'name': 'Brute Force Attack',
            'log': {{
                'timestamp': 'Jan 15, 2024 @ 14:30:15.000',
                'agent.name': 'web-server-01',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Multiple failed SSH login attempts detected from IP',
                'rule.level': '12',
                'rule.id': '5551',
                'rule.mitre.technique': '["Brute Force: Password Guessing"]'
            }}
        }},
        {{
            'name': 'Privilege Escalation',
            'log': {{
                'timestamp': 'Jan 15, 2024 @ 16:45:22.000',
                'agent.name': 'debian-server',
                'rule.mitre.id': 'T1078',
                'rule.mitre.tactic': 'Privilege Escalation',
                'rule.description': 'Valid account used for administrative access',
                'rule.level': '10',
                'rule.id': '5501',
                'rule.mitre.technique': '["Valid Accounts"]'
            }}
        }},
        {{
            'name': 'Account Manipulation',
            'log': {{
                'timestamp': 'Jan 15, 2024 @ 13:20:45.000',
                'agent.name': 'windows-server',
                'rule.mitre.id': 'T1098',
                'rule.mitre.tactic': 'Persistence',
                'rule.description': 'User account permissions modified without authorization',
                'rule.level': '11',
                'rule.id': '5555',
                'rule.mitre.technique': '["Account Manipulation"]'
            }}
        }}
    ]
    
    print("=== Improved Wazuh Model Predictions ===")
    for test_log in test_logs:
        print(f"\\nTest: {{test_log['name']}}")
        print("-" * 40)
        
        result = predict_wazuh_attack_improved(model, scaler, encoder, test_log['log'], 
                                             {feature_columns}, agent_encoder, agent_type_encoder, 
                                             tactic_encoder, feature_selector)
        
        print(f"Predicted Attack: {{result['attack_type']}}")
        print(f"Confidence: {{result['confidence']:.3f}}")
        print("All class probabilities:")
        for class_name, prob in zip(result['all_classes'], result['probabilities']):
            print(f"  {{class_name}}: {{prob:.3f}}")
'''
    
    with open('use_improved_wazuh_model_example.py', 'w') as f:
        f.write(usage_code)
    
    print("Improved usage example created: use_improved_wazuh_model_example.py")

def main():
    print("=== Improved Wazuh Model Fine-tuning ===")
    
    try:
        # Load enhanced dataset
        df = load_enhanced_dataset()
        
        # Extract improved features
        df_processed, feature_columns, agent_encoder, agent_type_encoder, tactic_encoder = extract_improved_features(df)
        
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
        X_balanced, y_balanced = balance_dataset_improved(X, y_encoded, max_samples_per_class=800, min_samples_per_class=50)
        
        print(f"Balanced dataset shape: {X_balanced.shape}")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_balanced, y_balanced, test_size=0.3, random_state=42, stratify=y_balanced
        )
        
        # Select best features
        X_train_selected, selected_indices, feature_selector = select_best_features(X_train, y_train, k=30)
        X_test_selected = feature_selector.transform(X_test)
        
        # Scale features
        scaler = MinMaxScaler()
        X_train_scaled = scaler.fit_transform(X_train_selected)
        X_test_scaled = scaler.transform(X_test_selected)
        
        # Train multiple models
        results = train_multiple_models(X_train_scaled, X_test_scaled, y_train, y_test, feature_columns)
        
        # Find best model
        best_model_name = max(results.keys(), key=lambda k: results[k]['accuracy'])
        best_result = results[best_model_name]
        
        print(f"\n=== Best Model: {best_model_name} ===")
        print(f"Accuracy: {best_result['accuracy']:.4f}")
        print(f"Cross-validation: {best_result['cv_mean']:.4f} (+/- {best_result['cv_std']*2:.4f})")
        
        # Print classification report
        print("\nClassification Report:")
        print(classification_report(y_test, best_result['predictions'], 
                                  target_names=label_encoder.classes_))
        
        # Save best model and components
        print("Saving improved model...")
        joblib.dump(best_result['model'], 'improved_wazuh_fine_tuned_model.joblib')
        joblib.dump(scaler, 'improved_wazuh_fine_tuned_scaler.joblib')
        joblib.dump(label_encoder, 'improved_wazuh_fine_tuned_encoder.joblib')
        joblib.dump(agent_encoder, 'improved_wazuh_agent_encoder.joblib')
        joblib.dump(agent_type_encoder, 'improved_wazuh_agent_type_encoder.joblib')
        joblib.dump(tactic_encoder, 'improved_wazuh_tactic_encoder.joblib')
        joblib.dump(feature_selector, 'improved_wazuh_feature_selector.joblib')
        
        # Save model information
        with open('improved_wazuh_fine_tuned_model_info.txt', 'w') as f:
            f.write("Improved Fine-tuned Wazuh Intrusion Detection Model Results\n")
            f.write("=" * 60 + "\n")
            f.write(f"Best Model: {best_model_name}\n")
            f.write(f"Accuracy: {best_result['accuracy']:.4f}\n")
            f.write(f"Cross-validation: {best_result['cv_mean']:.4f} (+/- {best_result['cv_std']*2:.4f})\n")
            f.write(f"Training Time: {best_result['training_time']:.2f} seconds\n")
            f.write(f"Number of Features: {len(feature_columns)}\n")
            f.write(f"Selected Features: {len(selected_indices)}\n")
            f.write(f"Classes: {label_encoder.classes_.tolist()}\n")
            f.write(f"Feature Columns: {feature_columns}\n")
            f.write(f"Selected Feature Indices: {selected_indices.tolist()}\n")
        
        # Create usage example
        create_usage_example_improved(feature_columns, selected_indices)
        
        print("\nImproved fine-tuning completed successfully!")
        print("Files saved:")
        print("- improved_wazuh_fine_tuned_model.joblib")
        print("- improved_wazuh_fine_tuned_scaler.joblib")
        print("- improved_wazuh_fine_tuned_encoder.joblib")
        print("- improved_wazuh_agent_encoder.joblib")
        print("- improved_wazuh_agent_type_encoder.joblib")
        print("- improved_wazuh_tactic_encoder.joblib")
        print("- improved_wazuh_feature_selector.joblib")
        print("- improved_wazuh_fine_tuned_model_info.txt")
        print("- use_improved_wazuh_model_example.py")
        
        return True
        
    except Exception as e:
        print(f"Error during improved fine-tuning: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = main()
    if success:
        print("\n🎉 Improved fine-tuning process completed successfully!")
        print("You can now use the improved fine-tuned model with Wazuh logs.")
    else:
        print("\n❌ Improved fine-tuning failed. Please check the error messages above.")
