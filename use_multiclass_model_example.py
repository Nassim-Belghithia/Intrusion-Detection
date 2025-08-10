# -*- coding: utf-8 -*-
"""
Multi-Class Intrusion Detection Model Usage Example
"""

import joblib
import numpy as np
import pandas as pd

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
    sample_data = pd.read_csv('cicids2017Test.csv') # 78 features
    
    # Predict attack type
  # Predict attack type
for i, row in sample_data.iterrows():
    result = predict_attack_type(model, scaler, encoder, row.values)
    print(f"Line {i}: Predicted Attack = {result['attack_type']} | Confidence = {result['confidence']:.3f}")

