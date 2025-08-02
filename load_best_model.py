# -*- coding: utf-8 -*-
"""
Load and Use the Best Trained Model
This script loads the best model and demonstrates how to use it for predictions
"""

import joblib
import pandas as pd
import numpy as np
from sklearn.preprocessing import MinMaxScaler

def load_best_model():
    """Load the best model from the saved file"""
    try:
        # Read the best model info
        with open('best_model_info.txt', 'r') as f:
            lines = f.readlines()
        
        # Extract model file name
        model_file = None
        for line in lines:
            if line.startswith('File:'):
                model_file = line.split(':')[1].strip()
                break
        
        if model_file and model_file.endswith('.joblib'):
            print(f"Loading best model from: {model_file}")
            model = joblib.load(model_file)
            print(f"Model loaded successfully!")
            return model
        else:
            print("No valid model file found in best_model_info.txt")
            return None
            
    except Exception as e:
        print(f"Error loading model: {e}")
        return None

def predict_sample(model, sample_data):
    """Make prediction on a single sample"""
    try:
        # Ensure sample is 2D array
        if sample_data.ndim == 1:
            sample_data = sample_data.reshape(1, -1)
        
        # Make prediction
        prediction = model.predict(sample_data)
        probability = model.predict_proba(sample_data)
        
        # Convert prediction to label
        label = "Normal" if prediction[0] == 0 else "Anormal"
        
        return {
            'prediction': prediction[0],
            'label': label,
            'probability': probability[0],
            'confidence': max(probability[0])
        }
    except Exception as e:
        print(f"Error making prediction: {e}")
        return None

def predict_batch(model, data):
    """Make predictions on a batch of data"""
    try:
        predictions = model.predict(data)
        probabilities = model.predict_proba(data)
        
        results = []
        for i, (pred, prob) in enumerate(zip(predictions, probabilities)):
            label = "Normal" if pred == 0 else "Anormal"
            confidence = max(prob)
            
            results.append({
                'sample_id': i,
                'prediction': pred,
                'label': label,
                'probability': prob,
                'confidence': confidence
            })
        
        return results
    except Exception as e:
        print(f"Error making batch predictions: {e}")
        return None

def main():
    """Main function to demonstrate model usage"""
    print("CICIDS2017 Intrusion Detection - Model Usage")
    print("=" * 50)
    
    # Load the best model
    model = load_best_model()
    
    if model is None:
        print("Could not load model. Please run the training script first.")
        return
    
    print(f"Model type: {type(model).__name__}")
    
    # Example: Load a small sample from the dataset for testing
    try:
        print("\nLoading sample data for testing...")
        data = pd.read_csv('combined_cicids2017.csv')
        
        # Take a small sample
        sample_data = data.head(10)
        
        # Prepare features (exclude label column)
        features = sample_data.drop(' Label', axis=1)
        
        # Convert to numpy array
        X_sample = features.values
        
        # Make predictions
        print(f"\nMaking predictions on {len(X_sample)} samples...")
        results = predict_batch(model, X_sample)
        
        if results:
            print("\nPrediction Results:")
            print("-" * 50)
            for result in results:
                print(f"Sample {result['sample_id']}: {result['label']} "
                      f"(confidence: {result['confidence']:.3f})")
        
        # Show actual labels for comparison
        print(f"\nActual Labels:")
        print("-" * 20)
        for i, label in enumerate(sample_data[' Label']):
            print(f"Sample {i}: {label}")
        
    except Exception as e:
        print(f"Error testing model: {e}")
        print("You can still use the model with your own data.")
    
    print(f"\nTo use this model with your own data:")
    print(f"1. Load the model: model = joblib.load('{model.__class__.__name__.lower()}.joblib')")
    print(f"2. Prepare your data (78 features)")
    print(f"3. Make predictions: prediction = model.predict(your_data)")
    print(f"4. Get probabilities: prob = model.predict_proba(your_data)")

if __name__ == "__main__":
    main() 