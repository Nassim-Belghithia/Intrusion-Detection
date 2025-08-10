# -*- coding: utf-8 -*-
"""
Fine-tune Multiclass Intrusion Detection Model for Wazuh Logs
Adapt the best model (Gradient Boosting) to work with Wazuh structured logs
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
import matplotlib.pyplot as plt
import seaborn as sns
import time
import re
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

def extract_features_from_wazuh_logs(df):
    """
    Extract numerical features from Wazuh structured logs
    """
    print("Extracting features from Wazuh logs...")
    
    # Create a copy to avoid modifying original data
    df_processed = df.copy()
    
    # 1. Time-based features
    print("Extracting time-based features...")
    df_processed['timestamp'] = pd.to_datetime(df_processed['timestamp'], errors='coerce')
    df_processed['hour'] = df_processed['timestamp'].dt.hour
    df_processed['day_of_week'] = df_processed['timestamp'].dt.dayofweek
    df_processed['month'] = df_processed['timestamp'].dt.month
    df_processed['is_weekend'] = df_processed['day_of_week'].isin([5, 6]).astype(int)
    df_processed['is_business_hour'] = ((df_processed['hour'] >= 9) & (df_processed['hour'] <= 17)).astype(int)
    
    # 2. Agent-based features
    print("Extracting agent-based features...")
    df_processed['agent_count'] = df_processed.groupby('timestamp')['agent.name'].transform('count')
    df_processed['unique_agents'] = df_processed.groupby('timestamp')['agent.name'].transform('nunique')
    
    # 3. Rule-based features
    print("Extracting rule-based features...")
    df_processed['rule_level_numeric'] = pd.to_numeric(df_processed['rule.level'], errors='coerce').fillna(0)
    df_processed['rule_id_numeric'] = pd.to_numeric(df_processed['rule.id'], errors='coerce').fillna(0)
    
    # 4. MITRE ATT&CK technique features
    print("Extracting MITRE ATT&CK features...")
    df_processed['mitre_technique_count'] = df_processed['rule.mitre.technique'].str.count(r'\[').fillna(0)
    df_processed['has_mitre_technique'] = df_processed['rule.mitre.technique'].notna().astype(int)
    
    # 5. Text-based features from rule descriptions
    print("Extracting text-based features...")
    # Clean rule descriptions
    df_processed['rule_description_clean'] = df_processed['rule.description'].fillna('').astype(str)
    df_processed['rule_description_clean'] = df_processed['rule_description_clean'].str.lower()
    df_processed['rule_description_clean'] = df_processed['rule_description_clean'].str.replace(r'[^\w\s]', '', regex=True)
    
    # Extract common security keywords
    security_keywords = [
        'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
        'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
        'port', 'connection', 'network', 'firewall', 'access', 'denied',
        'authentication', 'authorization', 'session', 'timeout', 'error'
    ]
    
    for keyword in security_keywords:
        df_processed[f'keyword_{keyword}'] = df_processed['rule_description_clean'].str.contains(keyword).astype(int)
    
    # 6. Categorical encoding
    print("Encoding categorical features...")
    # Agent name encoding
    agent_encoder = LabelEncoder()
    df_processed['agent_name_encoded'] = agent_encoder.fit_transform(df_processed['agent.name'].fillna('unknown'))
    
    # Rule tactic encoding
    tactic_encoder = LabelEncoder()
    df_processed['tactic_encoded'] = tactic_encoder.fit_transform(df_processed['rule.mitre.tactic'].fillna('unknown'))
    
    # 7. Create target variable (attack classification)
    print("Creating target variable...")
    # Map MITRE techniques to attack categories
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
    
    # 8. Select numerical features for model training
    feature_columns = [
        'hour', 'day_of_week', 'month', 'is_weekend', 'is_business_hour',
        'agent_count', 'unique_agents', 'rule_level_numeric', 'rule_id_numeric',
        'mitre_technique_count', 'has_mitre_technique', 'agent_name_encoded', 'tactic_encoded'
    ]
    
    # Add keyword features
    keyword_features = [col for col in df_processed.columns if col.startswith('keyword_')]
    feature_columns.extend(keyword_features)
    
    print(f"Total features extracted: {len(feature_columns)}")
    print(f"Feature columns: {feature_columns}")
    
    return df_processed, feature_columns, agent_encoder, tactic_encoder

def balance_wazuh_dataset(X, y, max_samples_per_class=1000, min_samples_per_class=10):
    """Balance the Wazuh dataset by limiting samples per class and filtering rare classes"""
    unique_classes = np.unique(y)
    balanced_X = []
    balanced_y = []
    
    for class_label in unique_classes:
        class_indices = np.where(y == class_label)[0]
        
        # Skip classes with too few samples
        if len(class_indices) < min_samples_per_class:
            print(f"Skipping class {class_label} with only {len(class_indices)} samples")
            continue
            
        n_samples = min(len(class_indices), max_samples_per_class)
        
        # Randomly sample from this class
        selected_indices = np.random.choice(class_indices, n_samples, replace=False)
        balanced_X.append(X[selected_indices])
        balanced_y.append(y[selected_indices])
    
    if not balanced_X:
        raise ValueError("No classes have sufficient samples for training")
    
    return np.vstack(balanced_X), np.hstack(balanced_y)

def fine_tune_wazuh_model():
    """Fine-tune the best model for Wazuh logs"""
    print("=== Fine-tuning Multiclass Model for Wazuh Logs ===")
    
    try:
        # Load Wazuh logs dataset
        print("Loading Wazuh logs dataset...")
        wazuh_df = pd.read_csv('cleaned_structured_wazuh_logs.csv', on_bad_lines='skip')
        print(f"Original dataset shape: {wazuh_df.shape}")
        
        # Extract features
        df_processed, feature_columns, agent_encoder, tactic_encoder = extract_features_from_wazuh_logs(wazuh_df)
        
        # Prepare data for training
        X = df_processed[feature_columns].values
        y = df_processed['attack_type'].values
        
        print(f"Feature matrix shape: {X.shape}")
        print(f"Target distribution:")
        print(pd.Series(y).value_counts())
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        
        # Encode target labels
        label_encoder = LabelEncoder()
        y_encoded = label_encoder.fit_transform(y)
        
        print(f"Encoded labels: {label_encoder.classes_}")
        print(f"Number of classes: {len(label_encoder.classes_)}")
        
        # Balance the dataset
        print("Balancing dataset...")
        X_balanced, y_balanced = balance_wazuh_dataset(X, y_encoded, max_samples_per_class=1000, min_samples_per_class=10)
        
        print(f"Balanced dataset shape: {X_balanced.shape}")
        print(f"Balanced label distribution:")
        balanced_counts = pd.Series(y_balanced).value_counts()
        print(balanced_counts)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_balanced, y_balanced, test_size=0.3, random_state=42, stratify=y_balanced
        )
        
        print(f"Training samples: {len(X_train)}")
        print(f"Test samples: {len(X_test)}")
        
        # Scale features
        scaler = MinMaxScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # Load the best model (Gradient Boosting)
        print("Loading best model (Gradient Boosting)...")
        best_model = joblib.load('multiclass_model_gradient_boosting.joblib')
        
        # Fine-tune the model
        print("Fine-tuning the model...")
        start_time = time.time()
        
        # Update the model with new data
        best_model.fit(X_train_scaled, y_train)
        
        training_time = time.time() - start_time
        print(f"Training completed in {training_time:.2f} seconds")
        
        # Evaluate the fine-tuned model
        print("Evaluating fine-tuned model...")
        y_pred = best_model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"Fine-tuned Model Accuracy: {accuracy:.4f}")
        print("\nClassification Report:")
        # Get the actual classes present in the test set
        actual_classes = np.unique(np.concatenate([y_test, y_pred]))
        actual_class_names = [label_encoder.classes_[i] for i in actual_classes]
        print(classification_report(y_test, y_pred, target_names=actual_class_names))
        
        # Create confusion matrix
        plt.figure(figsize=(12, 8))
        cm = confusion_matrix(y_test, y_pred)
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=actual_class_names, 
                   yticklabels=actual_class_names)
        plt.title('Confusion Matrix - Fine-tuned Wazuh Model')
        plt.xlabel('Predicted')
        plt.ylabel('Actual')
        plt.xticks(rotation=45)
        plt.yticks(rotation=0)
        plt.tight_layout()
        plt.savefig('confusion_matrix_wazuh_fine_tuned.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        # Save the fine-tuned model and components
        print("Saving fine-tuned model...")
        joblib.dump(best_model, 'wazuh_fine_tuned_model.joblib')
        joblib.dump(scaler, 'wazuh_fine_tuned_scaler.joblib')
        joblib.dump(label_encoder, 'wazuh_fine_tuned_encoder.joblib')
        joblib.dump(agent_encoder, 'wazuh_agent_encoder.joblib')
        joblib.dump(tactic_encoder, 'wazuh_tactic_encoder.joblib')
        
        # Save feature information
        feature_info = {
            'feature_columns': feature_columns,
            'n_features': len(feature_columns),
            'accuracy': accuracy,
            'training_time': training_time,
            'classes': label_encoder.classes_.tolist()
        }
        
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
        print(f"Model saved as: wazuh_fine_tuned_model.joblib")
        print(f"Scaler saved as: wazuh_fine_tuned_scaler.joblib")
        print(f"Encoder saved as: wazuh_fine_tuned_encoder.joblib")
        
        return best_model, scaler, label_encoder, feature_columns
        
    except Exception as e:
        print(f"Error during fine-tuning: {e}")
        import traceback
        traceback.print_exc()
        return None, None, None, None

def create_wazuh_usage_example():
    """Create usage example for the fine-tuned Wazuh model"""
    usage_code = '''# -*- coding: utf-8 -*-
"""
Fine-tuned Wazuh Intrusion Detection Model Usage Example
"""

import joblib
import pandas as pd
import numpy as np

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
    # This is a simplified version - you'll need to implement the full feature extraction
    # based on the extract_features_from_wazuh_logs function
    
    features = np.zeros(len(feature_columns))
    
    # Example feature extraction (simplified)
    # You need to implement the full feature extraction logic here
    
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
                                feature_columns, agent_encoder, tactic_encoder)
    print(f"Predicted Attack: {result['attack_type']}")
    print(f"Confidence: {result['confidence']:.3f}")
'''
    
    with open('use_wazuh_fine_tuned_model_example.py', 'w') as f:
        f.write(usage_code)
    
    print("Usage example created: use_wazuh_fine_tuned_model_example.py")

if __name__ == "__main__":
    # Fine-tune the model
    model, scaler, encoder, feature_columns = fine_tune_wazuh_model()
    
    if model is not None:
        # Create usage example
        create_wazuh_usage_example()
        print("\nFine-tuning process completed successfully!")
    else:
        print("Fine-tuning failed. Please check the error messages above.")
