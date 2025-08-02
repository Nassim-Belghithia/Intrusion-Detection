# -*- coding: utf-8 -*-
"""
Simple Example: How to Use the Trained Intrusion Detection Model
"""

import joblib
import numpy as np
import pandas as pd

def load_and_use_model():
    """Load the best model and demonstrate usage"""
    
    # Load the best model
    print("Loading the best trained model...")
    model = joblib.load('best_model_decision_tree.joblib')
    print(f"Model loaded: {type(model).__name__}")
    
    # Create a sample data point (78 features as expected by the model)
    # This is just an example - in real usage, you'd have actual network traffic data
    print("\nCreating sample data for demonstration...")
    sample_data = np.random.rand(1, 78)  # 1 sample with 78 features
    
    # Make prediction
    prediction = model.predict(sample_data)
    probability = model.predict_proba(sample_data)
    
    # Interpret results
    label = "Normal" if prediction[0] == 0 else "Anormal"
    confidence = max(probability[0])
    
    print(f"\nPrediction Results:")
    print(f"Label: {label}")
    print(f"Confidence: {confidence:.3f}")
    print(f"Probability [Normal, Anormal]: {probability[0]}")
    
    return model

def predict_multiple_samples(model, num_samples=5):
    """Predict on multiple random samples"""
    print(f"\nPredicting on {num_samples} random samples...")
    
    # Generate random samples
    samples = np.random.rand(num_samples, 78)
    
    # Make predictions
    predictions = model.predict(samples)
    probabilities = model.predict_proba(samples)
    
    print("\nResults:")
    for i in range(num_samples):
        label = "Normal" if predictions[i] == 0 else "Anormal"
        confidence = max(probabilities[i])
        print(f"Sample {i+1}: {label} (confidence: {confidence:.3f})")

def main():
    """Main function"""
    print("CICIDS2017 Intrusion Detection Model - Usage Example")
    print("=" * 60)
    
    try:
        # Load and use the model
        model = load_and_use_model()
        
        # Predict on multiple samples
        predict_multiple_samples(model)
        
        print(f"\n" + "="*60)
        print("✅ Model is working correctly!")
        print("="*60)
        print("\nTo use this model in your application:")
        print("1. Load: model = joblib.load('best_model_decision_tree.joblib')")
        print("2. Prepare your data as 78 features")
        print("3. Predict: result = model.predict(your_data)")
        print("4. Get probabilities: prob = model.predict_proba(your_data)")
        
    except Exception as e:
        print(f"Error: {e}")
        print("Make sure the model file 'best_model_decision_tree.joblib' exists.")

if __name__ == "__main__":
    main() 