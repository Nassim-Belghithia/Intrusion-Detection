# -*- coding: utf-8 -*-
"""
Train Models with Selected Features
Compare performance between full feature set and selected features
"""

import pandas as pd
import numpy as np
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import MinMaxScaler
import time

def get_selected_features():
    """Get the top 5 features identified by feature selection"""
    selected_features = [
        'Init_Win_bytes_forward',
        ' Avg Bwd Segment Size', 
        ' Bwd Packet Length Mean',
        ' Packet Length Mean',
        ' Average Packet Size'
    ]
    return selected_features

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

def train_models_comparison():
    """Train models with full features vs selected features"""
    print("=== Model Training: Full Features vs Selected Features ===")
    
    try:
        # Load dataset
        print("Loading dataset...")
        dataset = pd.read_csv('combined_cicids2017.csv')
        
        # Prepare data
        X_full = dataset.iloc[:, :-1].values  # All 78 features
        y = dataset.iloc[:, -1].values
        y_binary = np.where(y == 'BENIGN', 0, 1)
        
        # Get selected features
        selected_features = get_selected_features()
        feature_names = dataset.columns[:-1].tolist()
        
        # Find indices of selected features
        selected_indices = []
        for feature in selected_features:
            if feature in feature_names:
                selected_indices.append(feature_names.index(feature))
        
        print(f"Selected features: {selected_features}")
        print(f"Selected feature indices: {selected_indices}")
        
        # Create subset with only selected features
        X_selected = X_full[:, selected_indices]
        
        print(f"Full features shape: {X_full.shape}")
        print(f"Selected features shape: {X_selected.shape}")
        
        # Clean data
        X_full_clean = clean_data(X_full)
        X_selected_clean = clean_data(X_selected)
        
        # Use smaller subset for faster training
        subset_size = min(50000, len(X_full_clean))
        indices = np.random.choice(len(X_full_clean), subset_size, replace=False)
        
        X_full_subset = X_full_clean[indices]
        X_selected_subset = X_selected_clean[indices]
        y_subset = y_binary[indices]
        
        # Split data
        split_idx = int(0.7 * len(X_full_subset))
        X_full_train, X_full_test = X_full_subset[:split_idx], X_full_subset[split_idx:]
        X_selected_train, X_selected_test = X_selected_subset[:split_idx], X_selected_subset[split_idx:]
        y_train, y_test = y_subset[:split_idx], y_subset[split_idx:]
        
        print(f"Training samples: {len(X_full_train)}")
        print(f"Test samples: {len(X_full_test)}")
        
        # Normalize data
        scaler_full = MinMaxScaler()
        scaler_selected = MinMaxScaler()
        
        X_full_train_scaled = scaler_full.fit_transform(X_full_train)
        X_full_test_scaled = scaler_full.transform(X_full_test)
        X_selected_train_scaled = scaler_selected.fit_transform(X_selected_train)
        X_selected_test_scaled = scaler_selected.transform(X_selected_test)
        
        # Models to test
        models = {
            'Decision Tree': DecisionTreeClassifier(random_state=0, max_depth=8),
            'Random Forest': RandomForestClassifier(n_estimators=30, random_state=0, max_depth=8),
            'Logistic Regression': LogisticRegression(random_state=0, max_iter=500)
        }
        
        results = {}
        
        for name, model in models.items():
            print(f"\n{'='*50}")
            print(f"Training {name}")
            print(f"{'='*50}")
            
            # Train with full features
            print(f"Training with FULL features ({X_full_train_scaled.shape[1]} features)...")
            start_time = time.time()
            model_full = model.__class__(**model.get_params())
            model_full.fit(X_full_train_scaled, y_train)
            y_pred_full = model_full.predict(X_full_test_scaled)
            accuracy_full = accuracy_score(y_test, y_pred_full)
            training_time_full = time.time() - start_time
            
            print(f"Full features - Accuracy: {accuracy_full:.4f}, Time: {training_time_full:.2f}s")
            
            # Train with selected features
            print(f"Training with SELECTED features ({X_selected_train_scaled.shape[1]} features)...")
            start_time = time.time()
            model_selected = model.__class__(**model.get_params())
            model_selected.fit(X_selected_train_scaled, y_train)
            y_pred_selected = model_selected.predict(X_selected_test_scaled)
            accuracy_selected = accuracy_score(y_test, y_pred_selected)
            training_time_selected = time.time() - start_time
            
            print(f"Selected features - Accuracy: {accuracy_selected:.4f}, Time: {training_time_selected:.2f}s")
            
            # Compare results
            accuracy_diff = accuracy_selected - accuracy_full
            time_improvement = (training_time_full - training_time_selected) / training_time_full * 100
            
            print(f"Accuracy difference: {accuracy_diff:+.4f}")
            print(f"Time improvement: {time_improvement:+.1f}%")
            
            # Save results
            results[name] = {
                'full_accuracy': accuracy_full,
                'selected_accuracy': accuracy_selected,
                'full_time': training_time_full,
                'selected_time': training_time_selected,
                'accuracy_diff': accuracy_diff,
                'time_improvement': time_improvement
            }
            
            # Save models
            joblib.dump(model_full, f'best_model_{name.lower().replace(" ", "_")}_full.joblib')
            joblib.dump(model_selected, f'best_model_{name.lower().replace(" ", "_")}_selected.joblib')
            
            print(f"Models saved: {name}")
        
        # Print summary
        print(f"\n{'='*60}")
        print("SUMMARY: Full Features vs Selected Features")
        print(f"{'='*60}")
        
        for name, result in results.items():
            print(f"\n{name}:")
            print(f"  Full features: {result['full_accuracy']:.4f} accuracy, {result['full_time']:.2f}s")
            print(f"  Selected features: {result['selected_accuracy']:.4f} accuracy, {result['selected_time']:.2f}s")
            print(f"  Accuracy difference: {result['accuracy_diff']:+.4f}")
            print(f"  Time improvement: {result['time_improvement']:+.1f}%")
        
        # Save comparison results
        with open('feature_selection_comparison.txt', 'w') as f:
            f.write("Feature Selection Model Comparison\n")
            f.write("=" * 40 + "\n\n")
            f.write(f"Selected features: {selected_features}\n\n")
            
            for name, result in results.items():
                f.write(f"{name}:\n")
                f.write(f"  Full features: {result['full_accuracy']:.4f} accuracy, {result['full_time']:.2f}s\n")
                f.write(f"  Selected features: {result['selected_accuracy']:.4f} accuracy, {result['selected_time']:.2f}s\n")
                f.write(f"  Accuracy difference: {result['accuracy_diff']:+.4f}\n")
                f.write(f"  Time improvement: {result['time_improvement']:+.1f}%\n\n")
        
        print(f"\nResults saved to 'feature_selection_comparison.txt'")
        
        return results
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return None

def main():
    """Main function"""
    print("CICIDS2017 - Feature Selection Model Comparison")
    print("=" * 60)
    
    results = train_models_comparison()
    
    if results:
        print(f"\n✅ Comparison completed successfully!")
        print("Files created:")
        print("- best_model_*_full.joblib (models with all features)")
        print("- best_model_*_selected.joblib (models with selected features)")
        print("- feature_selection_comparison.txt (comparison results)")
    else:
        print(f"\n❌ Comparison failed!")

if __name__ == "__main__":
    main() 