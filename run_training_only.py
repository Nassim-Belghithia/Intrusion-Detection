# -*- coding: utf-8 -*-
"""
CICIDS2017 Training Only - Skip Dataset Combination
This script trains models directly on the existing combined dataset
"""

import pandas as pd
import numpy as np
import data
import model_ANN
import featureSelection
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
import time

def analyze_existing_dataset():
    """Analyze the existing combined dataset"""
    print("=== Analyzing Existing Combined Dataset ===")
    
    try:
        df = pd.read_csv('combined_cicids2017.csv')
        print(f"Dataset shape: {df.shape}")
        print(f"Features: {len(df.columns) - 1}")
        
        # Label analysis
        labels = df.iloc[:, -1].unique()
        print(f"Unique labels: {labels}")
        print(f"Number of classes: {len(labels)}")
        
        print("\nLabel distribution:")
        label_counts = df.iloc[:, -1].value_counts()
        print(label_counts)
        
        # Check for class imbalance
        total_samples = len(df)
        for label, count in label_counts.items():
            percentage = (count / total_samples) * 100
            print(f"{label}: {count} samples ({percentage:.2f}%)")
        
        return labels
        
    except Exception as e:
        print(f"Error reading combined dataset: {e}")
        return None

def run_data_processing():
    """Run the data processing components"""
    print("\n=== Data Processing ===")
    try:
        LabelColumnName = ' Label'
        
        # Load data with binary classification
        print("Loading data with binary classification...")
        dataset, featureList = data.loadData('combined_cicids2017.csv', LabelColumnName, 2)
        print(f"Dataset shape: {dataset.shape}")
        print(f"Features: {len(featureList)}")
        
        # Split the data
        print("Splitting dataset...")
        X_train, X_test, y_train, y_test = data.train_test_dataset(dataset, LabelColumnName)
        
        # Fix the shape of y_train and y_test (convert from 2D to 1D)
        y_train = y_train.ravel()
        y_test = y_test.ravel()
        
        print(f"X_train shape: {X_train.shape}")
        print(f"X_test shape: {X_test.shape}")
        print(f"y_train shape: {y_train.shape}")
        print(f"y_test shape: {y_test.shape}")
        
        # Check unique values in y_train and y_test
        print(f"Unique values in y_train: {np.unique(y_train)}")
        print(f"Unique values in y_test: {np.unique(y_test)}")
        
        return X_train, X_test, y_train, y_test, featureList
        
    except Exception as e:
        print(f"Error in data processing: {e}")
        return None, None, None, None, None

def run_traditional_models(X_train, X_test, y_train, y_test):
    """Run traditional machine learning models"""
    print("\n=== Traditional Machine Learning Models ===")
    
    if X_train is None:
        print("Skipping traditional models due to data issues")
        return {}
    
    # Use a smaller subset for faster training
    print("Using subset of data for faster training...")
    subset_size = min(50000, len(X_train))  # Reduced subset size
    indices = np.random.choice(len(X_train), subset_size, replace=False)
    
    X_train_subset = X_train[indices]
    y_train_subset = y_train[indices]
    
    # Use a smaller test set too
    test_subset_size = min(10000, len(X_test))
    test_indices = np.random.choice(len(X_test), test_subset_size, replace=False)
    X_test_subset = X_test[test_indices]
    y_test_subset = y_test[test_indices]
    
    print(f"Training on {len(X_train_subset)} samples, testing on {len(X_test_subset)} samples")
    
    models = {
        'Decision Tree': DecisionTreeClassifier(random_state=0, max_depth=8),
        'Random Forest': RandomForestClassifier(n_estimators=30, random_state=0, max_depth=8),
        'Gradient Boosting': GradientBoostingClassifier(random_state=0, n_estimators=30),
        'Logistic Regression': LogisticRegression(random_state=0, max_iter=500)
    }
    
    results = {}
    trained_models = {}
    
    for name, model_instance in models.items():
        try:
            print(f"\nTraining {name}...")
            start_time = time.time()
            
            # Train the model
            model_instance.fit(X_train_subset, y_train_subset)
            
            # Make predictions
            y_pred = model_instance.predict(X_test_subset)
            
            # Calculate accuracy
            accuracy = accuracy_score(y_test_subset, y_pred)
            results[name] = accuracy
            
            training_time = time.time() - start_time
            print(f"{name} Accuracy: {accuracy:.4f}")
            print(f"Training time: {training_time:.2f} seconds")
            
            # Save the trained model
            model_filename = f"best_model_{name.replace(' ', '_').lower()}.joblib"
            joblib.dump(model_instance, model_filename)
            trained_models[name] = model_filename
            print(f"Model saved as {model_filename}")
            
            # Generate classification report
            print(f"\nClassification Report for {name}:")
            print(classification_report(y_test_subset, y_pred, target_names=['Normal', 'Anormal']))
            
        except Exception as e:
            print(f"Error with {name}: {e}")
    
    return results, trained_models

def run_ann_model(X_train, X_test, y_train, y_test):
    """Run the Artificial Neural Network model"""
    print("\n=== Artificial Neural Network ===")
    
    if X_train is None:
        print("Skipping ANN model due to data issues")
        return None
    
    try:
        # Use smaller subset for faster training
        subset_size = min(20000, len(X_train))
        indices = np.random.choice(len(X_train), subset_size, replace=False)
        
        X_train_subset = X_train[indices]
        y_train_subset = y_train[indices]
        
        test_subset_size = min(5000, len(X_test))
        test_indices = np.random.choice(len(X_test), test_subset_size, replace=False)
        X_test_subset = X_test[test_indices]
        y_test_subset = y_test[test_indices]
        
        print(f"Training ANN on {len(X_train_subset)} samples, testing on {len(X_test_subset)} samples")
        
        # ANN parameters
        epochCount = 10  # Reduced for faster execution
        batchSize = 64
        input_dim = X_train_subset.shape[1]
        unit1 = 32
        unit2 = 16
        unit3 = 2  # Binary classification
        targetNames = ['Normal', 'Anormal']
        fileName = "ann_model"
        
        print("Training ANN...")
        start_time = time.time()
        
        model_ANN.createANN(X_train_subset, X_test_subset, y_train_subset, y_test_subset, epochCount, 
                           batchSize, input_dim, unit1, unit2, unit3, 
                           targetNames, fileName)
        
        training_time = time.time() - start_time
        print(f"ANN training time: {training_time:.2f} seconds")
        
        return f"{fileName}.json", f"{fileName}.h5"
        
    except Exception as e:
        print(f"Error in ANN model: {e}")
        return None

def select_best_model(results, trained_models, ann_files=None):
    """Select the best performing model"""
    print("\n=== Model Selection ===")
    
    if not results:
        print("No models were successfully trained.")
        return None
    
    # Find the best traditional model
    best_model_name = max(results, key=results.get)
    best_accuracy = results[best_model_name]
    
    print(f"Best traditional model: {best_model_name} with accuracy: {best_accuracy:.4f}")
    print(f"Model file: {trained_models[best_model_name]}")
    
    # If ANN was trained, compare with traditional models
    if ann_files:
        print(f"ANN model files: {ann_files}")
        print("Note: ANN accuracy was printed during training")
    
    # Save the best model info
    best_model_info = {
        'name': best_model_name,
        'accuracy': best_accuracy,
        'file': trained_models[best_model_name],
        'type': 'traditional'
    }
    
    with open('best_model_info.txt', 'w') as f:
        f.write(f"Best Model: {best_model_name}\n")
        f.write(f"Accuracy: {best_accuracy:.4f}\n")
        f.write(f"File: {trained_models[best_model_name]}\n")
        f.write(f"Type: Traditional ML\n")
        f.write(f"\nAll Results:\n")
        for name, acc in results.items():
            f.write(f"{name}: {acc:.4f}\n")
    
    print(f"\nBest model information saved to 'best_model_info.txt'")
    print(f"Best model file: {trained_models[best_model_name]}")
    
    return best_model_info

def run_feature_selection(X, y, featureList):
    """Run feature selection methods"""
    print("\n=== Feature Selection ===")
    
    if X is None:
        print("Skipping feature selection due to data issues")
        return
    
    try:
        # Use smaller subset for feature selection
        subset_size = min(20000, len(X))
        indices = np.random.choice(len(X), subset_size, replace=False)
        X_subset = X[indices]
        y_subset = y[indices]
        
        print(f"Running feature selection on {len(X_subset)} samples...")
        
        # Random Forest Feature Selection
        print("Running Random Forest Feature Selection...")
        dataset = pd.read_csv('combined_cicids2017.csv')
        featureScoreDataFrame, featureDataFrame = featureSelection.randomForestSelection(
            X_subset, y_subset, featureList, ' Label', dataset, 15)
        print("Random Forest feature selection completed")
        
        # Univariate Feature Selection
        print("Running Univariate Feature Selection...")
        featureScoreDataFrame, featureDataFrame = featureSelection.univariateSelection(
            X_subset, y_subset, featureList, ' Label', dataset, 15)
        print("Univariate feature selection completed")
        
    except Exception as e:
        print(f"Error in feature selection: {e}")

def main():
    """Main function to run the training only"""
    print("CICIDS2017 Intrusion Detection - Training Only")
    print("=" * 60)
    
    # Step 1: Analyze existing dataset
    labels = analyze_existing_dataset()
    
    if labels is None:
        print("Could not read the combined dataset. Please ensure 'combined_cicids2017.csv' exists.")
        return
    
    # Step 2: Run data processing
    X_train, X_test, y_train, y_test, featureList = run_data_processing()
    
    # Step 3: Run traditional models
    model_results, trained_models = run_traditional_models(X_train, X_test, y_train, y_test)
    
    # Step 4: Run ANN model
    ann_files = run_ann_model(X_train, X_test, y_train, y_test)
    
    # Step 5: Select best model
    best_model = select_best_model(model_results, trained_models, ann_files)
    
    # Step 6: Run feature selection
    X, y = data.datasetSplit(pd.read_csv('combined_cicids2017.csv'), ' Label')
    run_feature_selection(X, y, featureList)
    
    # Step 7: Print summary
    print("\n" + "="*60)
    print("TRAINING COMPLETED")
    print("="*60)
    print("Models trained:")
    for name, accuracy in model_results.items():
        print(f"  {name}: {accuracy:.4f}")
    
    if best_model:
        print(f"\n🏆 BEST MODEL: {best_model['name']}")
        print(f"   Accuracy: {best_model['accuracy']:.4f}")
        print(f"   File: {best_model['file']}")
        print(f"   To load: joblib.load('{best_model['file']}')")
    
    print("="*60)

if __name__ == "__main__":
    main() 