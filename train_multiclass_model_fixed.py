# -*- coding: utf-8 -*-
"""
Multi-Class Intrusion Detection Model (Fixed)
Train models to detect specific attack types with proper class handling
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import matplotlib.pyplot as plt
import seaborn as sns
import time

def clean_data(X):
    """Clean the data by handling infinite values and NaN"""
    # Handle infinite values
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    
    # Replace very large values with median
    for col in range(X.shape[1]):
        col_data = X[:, col]
        median_val = np.median(col_data)
        # Replace values that are too large (more than 10x the median)
        large_threshold = median_val * 10
        X[:, col] = np.where(np.abs(col_data) > large_threshold, median_val, col_data)
    
    return X

def balance_dataset(X, y, max_samples_per_class=5000):
    """Balance the dataset by limiting samples per class"""
    unique_classes = np.unique(y)
    balanced_X = []
    balanced_y = []
    
    for class_label in unique_classes:
        class_indices = np.where(y == class_label)[0]
        n_samples = min(len(class_indices), max_samples_per_class)
        
        # Randomly sample from this class
        selected_indices = np.random.choice(class_indices, n_samples, replace=False)
        balanced_X.append(X[selected_indices])
        balanced_y.append(y[selected_indices])
    
    return np.vstack(balanced_X), np.hstack(balanced_y)

def train_multiclass_models():
    """Train multi-class models to detect specific attack types"""
    print("=== Multi-Class Intrusion Detection Model Training ===")
    
    try:
        # Load dataset
        print("Loading dataset...")
        dataset = pd.read_csv('combined_cicids2017.csv')
        
        # Prepare data
        X = dataset.iloc[:, :-1].values  # All features
        y = dataset.iloc[:, -1].values   # Labels (all attack types)
        
        print(f"X shape: {X.shape}")
        print(f"Unique labels: {np.unique(y)}")
        print(f"Label distribution:")
        label_counts = pd.Series(y).value_counts()
        print(label_counts)
        
        # Clean data
        X_clean = clean_data(X)
        
        # Encode labels
        label_encoder = LabelEncoder()
        y_encoded = label_encoder.fit_transform(y)
        
        print(f"Encoded labels: {label_encoder.classes_}")
        print(f"Number of classes: {len(label_encoder.classes_)}")
        
        # Balance the dataset to handle class imbalance
        print("Balancing dataset...")
        X_balanced, y_balanced = balance_dataset(X_clean, y_encoded, max_samples_per_class=5000)
        
        print(f"Balanced dataset shape: {X_balanced.shape}")
        print(f"Balanced label distribution:")
        balanced_counts = pd.Series(y_balanced).value_counts()
        print(balanced_counts)
        
        # Split data with stratification to ensure all classes are represented
        X_train, X_test, y_train, y_test = train_test_split(
            X_balanced, y_balanced, test_size=0.3, random_state=42, stratify=y_balanced
        )
        
        print(f"Training samples: {len(X_train)}")
        print(f"Test samples: {len(X_test)}")
        
        # Normalize data
        scaler = MinMaxScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # Models to test
        models = {
            'Decision Tree': DecisionTreeClassifier(random_state=0, max_depth=10),
            'Random Forest': RandomForestClassifier(n_estimators=50, random_state=0, max_depth=10),
            'Gradient Boosting': GradientBoostingClassifier(random_state=0, n_estimators=50),
            'Logistic Regression': LogisticRegression(random_state=0, max_iter=1000, multi_class='ovr')
        }
        
        results = {}
        trained_models = {}
        
        for name, model in models.items():
            print(f"\n{'='*50}")
            print(f"Training {name}")
            print(f"{'='*50}")
            
            # Train model
            start_time = time.time()
            model.fit(X_train_scaled, y_train)
            training_time = time.time() - start_time
            
            # Make predictions
            y_pred = model.predict(X_test_scaled)
            accuracy = accuracy_score(y_test, y_pred)
            
            print(f"Training time: {training_time:.2f} seconds")
            print(f"Accuracy: {accuracy:.4f}")
            
            # Generate classification report with proper labels
            unique_test_classes = np.unique(y_test)
            class_names = [label_encoder.classes_[i] for i in unique_test_classes]
            
            print(f"\nClassification Report:")
            print(classification_report(y_test, y_pred, target_names=class_names))
            
            # Save results
            results[name] = {
                'accuracy': accuracy,
                'training_time': training_time,
                'predictions': y_pred,
                'true_labels': y_test,
                'class_names': class_names
            }
            
            # Save model
            model_filename = f'multiclass_model_{name.lower().replace(" ", "_")}.joblib'
            joblib.dump(model, model_filename)
            trained_models[name] = model_filename
            
            # Save scaler and label encoder for this model
            scaler_filename = f'multiclass_scaler_{name.lower().replace(" ", "_")}.joblib'
            encoder_filename = f'multiclass_encoder_{name.lower().replace(" ", "_")}.joblib'
            joblib.dump(scaler, scaler_filename)
            joblib.dump(label_encoder, encoder_filename)
            
            print(f"Model saved as: {model_filename}")
            print(f"Scaler saved as: {scaler_filename}")
            print(f"Label encoder saved as: {encoder_filename}")
        
        # Find best model
        best_model_name = max(results, key=lambda x: results[x]['accuracy'])
        best_accuracy = results[best_model_name]['accuracy']
        
        print(f"\n{'='*60}")
        print("MULTI-CLASS MODEL TRAINING COMPLETED")
        print(f"{'='*60}")
        print(f"🏆 BEST MODEL: {best_model_name}")
        print(f"   Accuracy: {best_accuracy:.4f}")
        print(f"   File: {trained_models[best_model_name]}")
        
        # Save best model info
        with open('multiclass_model_info.txt', 'w') as f:
            f.write("Multi-Class Intrusion Detection Model Results\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"Best Model: {best_model_name}\n")
            f.write(f"Best Accuracy: {best_accuracy:.4f}\n")
            f.write(f"Best Model File: {trained_models[best_model_name]}\n\n")
            f.write("All Results:\n")
            for name, result in results.items():
                f.write(f"{name}: {result['accuracy']:.4f} accuracy, {result['training_time']:.2f}s\n")
        
        # Create confusion matrix for best model
        create_confusion_matrix(results[best_model_name]['true_labels'], 
                              results[best_model_name]['predictions'], 
                              results[best_model_name]['class_names'], 
                              best_model_name)
        
        return results, trained_models, label_encoder.classes_
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return None, None, None

def create_confusion_matrix(y_true, y_pred, class_names, model_name):
    """Create and save confusion matrix"""
    try:
        cm = confusion_matrix(y_true, y_pred)
        
        plt.figure(figsize=(14, 12))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=class_names, yticklabels=class_names)
        plt.title(f'Confusion Matrix - {model_name}')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.xticks(rotation=45, ha='right')
        plt.yticks(rotation=0)
        plt.tight_layout()
        plt.savefig(f'confusion_matrix_{model_name.lower().replace(" ", "_")}.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        print(f"Confusion matrix saved as: confusion_matrix_{model_name.lower().replace(' ', '_')}.png")
        
    except Exception as e:
        print(f"Error creating confusion matrix: {e}")

def create_usage_example():
    """Create an example script for using the multi-class model"""
    example_code = '''# -*- coding: utf-8 -*-
"""
Multi-Class Intrusion Detection Model Usage Example
"""

import joblib
import numpy as np

def load_multiclass_model(model_name="multiclass_model_decision_tree"):
    """Load the multi-class model and related components"""
    model = joblib.load(f'{model_name}.joblib')
    scaler = joblib.load(f'multiclass_scaler_{model_name.split("_", 2)[2]}.joblib')
    encoder = joblib.load(f'multiclass_encoder_{model_name.split("_", 2)[2]}.joblib')
    return model, scaler, encoder

def predict_attack_type(model, scaler, encoder, network_data):
    """Predict the specific attack type"""
    # Ensure data is 2D
    if network_data.ndim == 1:
        network_data = network_data.reshape(1, -1)
    
    # Scale the data
    network_data_scaled = scaler.transform(network_data)
    
    # Make prediction
    prediction_encoded = model.predict(network_data_scaled)
    prediction_prob = model.predict_proba(network_data_scaled)
    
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
    # Load the model
    model, scaler, encoder = load_multiclass_model()
    
    # Example: Create random network data (replace with real data)
    sample_data = np.random.rand(1, 78)  # 78 features
    
    # Predict attack type
    result = predict_attack_type(model, scaler, encoder, sample_data)
    
    print(f"Predicted Attack Type: {result['attack_type']}")
    print(f"Confidence: {result['confidence']:.3f}")
    print(f"All possible classes: {result['all_classes']}")
'''
    
    with open('use_multiclass_model_example.py', 'w') as f:
        f.write(example_code)
    
    print("Usage example saved as: use_multiclass_model_example.py")

def main():
    """Main function"""
    print("CICIDS2017 Multi-Class Intrusion Detection (Fixed)")
    print("=" * 60)
    
    results, trained_models, class_names = train_multiclass_models()
    
    if results:
        print(f"\n✅ Multi-class training completed successfully!")
        print(f"Number of attack types: {len(class_names)}")
        print(f"Attack types: {class_names}")
        
        # Create usage example
        create_usage_example()
        
        print(f"\nFiles created:")
        print("- multiclass_model_*.joblib (trained models)")
        print("- multiclass_scaler_*.joblib (data scalers)")
        print("- multiclass_encoder_*.joblib (label encoders)")
        print("- multiclass_model_info.txt (results summary)")
        print("- use_multiclass_model_example.py (usage example)")
        print("- confusion_matrix_*.png (confusion matrices)")
        
    else:
        print(f"\n❌ Multi-class training failed!")

if __name__ == "__main__":
    main() 