# CICIDS2017 Intrusion Detection System

## 📋 Project Overview

This project implements a comprehensive Intrusion Detection System (IDS) using machine learning techniques on the CICIDS2017 dataset. The system can detect various types of network attacks and classify traffic as either normal or anomalous.

## 🎯 Project Goals

- Combine and preprocess the full CICIDS2017 dataset
- Train multiple machine learning models for intrusion detection
- Compare model performance and select the best one
- Create a deployable pretrained model
- Provide easy-to-use scripts for model loading and prediction

## 📊 Dataset Analysis

### Dataset Composition
The project uses the complete CICIDS2017 dataset, which contains **2,830,743 samples** with **78 features** and **15 different classes**:

| Attack Type | Samples | Percentage |
|-------------|---------|------------|
| **BENIGN** | 2,273,097 | 80.30% |
| DoS Hulk | 231,073 | 8.16% |
| PortScan | 158,930 | 5.61% |
| DDoS | 128,027 | 4.52% |
| DoS GoldenEye | 10,293 | 0.36% |
| FTP-Patator | 7,938 | 0.28% |
| SSH-Patator | 5,897 | 0.21% |
| DoS slowloris | 5,796 | 0.20% |
| DoS Slowhttptest | 5,499 | 0.19% |
| Bot | 1,966 | 0.07% |
| Web Attack - Brute Force | 1,507 | 0.05% |
| Web Attack - XSS | 652 | 0.02% |
| Infiltration | 36 | 0.00% |
| Web Attack - Sql Injection | 21 | 0.00% |
| Heartbleed | 11 | 0.00% |

### Dataset Files Used
The project combines data from multiple CICIDS2017 files:
- `Monday-WorkingHours.pcap_ISCX.csv` - BENIGN traffic
- `Tuesday-WorkingHours.pcap_ISCX.csv` - BENIGN, FTP-Patator, SSH-Patator
- `Wednesday-workingHours.pcap_ISCX.csv` - BENIGN, DoS attacks, Heartbleed
- `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` - BENIGN, Web Attacks
- `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` - BENIGN, Infiltration
- `Friday-WorkingHours-Morning.pcap_ISCX.csv` - BENIGN, Bot
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` - BENIGN, PortScan
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` - BENIGN, DDoS

### Features
The dataset contains 78 network traffic features including:
- Flow duration, packet counts, packet lengths
- Inter-arrival times, flow statistics
- TCP flags, header lengths
- Bulk transfer characteristics
- Window sizes, segment sizes
- And many more network flow characteristics

## 🤖 Models Trained

### Traditional Machine Learning Models

| Model | Accuracy | Training Time | File Size |
|-------|----------|---------------|-----------|
| **Decision Tree** | **99.62%** | 2.06s | 9.6KB |
| Random Forest | 99.48% | 4.65s | 369KB |
| Gradient Boosting | 99.17% | 80.05s | 168KB |
| Logistic Regression | 87.40% | 11.90s | 2.7KB |

### 🏆 Best Model: Decision Tree
- **Accuracy**: 99.62%
- **File**: `best_model_decision_tree.joblib`
- **Type**: Traditional Machine Learning
- **Advantages**: Fast training, high accuracy, small file size

## 📁 Project Structure

```
CICIDS2017-master/
├── 📊 Data Files
│   ├── combined_cicids2017.csv          # Combined dataset (921MB)
│   ├── dataset.csv                      # Original single-class dataset
│   └── MachineLearningCVE/              # Individual dataset files
│
├── 🤖 Trained Models
│   ├── best_model_decision_tree.joblib      # Best model (9.6KB)
│   ├── best_model_random_forest.joblib      # Random Forest model
│   ├── best_model_gradient_boosting.joblib  # Gradient Boosting model
│   └── best_model_logistic_regression.joblib # Logistic Regression model
│
├── 📝 Scripts
│   ├── run_training_only.py             # Main training script
│   ├── run_full_project.py              # Full project runner
│   ├── load_best_model.py               # Model loading utility
│   ├── use_model_example.py             # Usage example
│   └── check_dataset.py                 # Dataset analysis
│
├── 🔧 Core Modules
│   ├── data.py                          # Data processing functions
│   ├── model.py                         # Traditional ML models
│   ├── model_ANN.py                     # Neural network models
│   └── featureSelection.py              # Feature selection methods
│
└── 📋 Documentation
    ├── README.md                        # This file
    ├── best_model_info.txt              # Model results summary
    ├── feature_selection_summary.txt     # Feature selection results
    └── CICIDS2017.ipynb                 # Original notebook
```

## 🚀 Quick Start

### 1. Load and Use the Best Model

```python
import joblib
import numpy as np

# Load the best trained model
model = joblib.load('best_model_decision_tree.joblib')

# Prepare your data (78 features)
your_data = np.array([[...]])  # Your network traffic features

# Make prediction
prediction = model.predict(your_data)
probability = model.predict_proba(your_data)

# Interpret results
label = "Normal" if prediction[0] == 0 else "Anormal"
confidence = max(probability[0])
print(f"Prediction: {label}, Confidence: {confidence:.3f}")
```

### 2. Run the Complete Training Pipeline

```bash
python run_training_only.py
```

### 3. Test the Model

```bash
python use_model_example.py
```

## 📈 Model Performance Analysis

### Binary Classification Results
The models were trained for binary classification (Normal vs Anormal):
- **Normal**: BENIGN traffic
- **Anormal**: All attack types combined

### Performance Metrics
- **Decision Tree**: 99.62% accuracy with fast inference
- **Random Forest**: 99.48% accuracy with good generalization
- **Gradient Boosting**: 99.17% accuracy with robust performance
- **Logistic Regression**: 87.40% accuracy (lower due to linear assumptions)

### Training Details
- **Training samples**: 50,000 (subset for speed)
- **Test samples**: 10,000
- **Features**: 78 network traffic characteristics
- **Classes**: 2 (Normal/Anormal)

## 🔍 Feature Engineering

The project includes comprehensive feature selection methods:

### **Feature Selection Results**

**Top 5 Most Important Features** (identified by all 3 methods):
1. **Init_Win_bytes_forward** - Initial window size for forward direction
2. **Avg Bwd Segment Size** - Average backward segment size  
3. **Bwd Packet Length Mean** - Mean backward packet length
4. **Packet Length Mean** - Mean packet length
5. **Average Packet Size** - Average packet size

### **Feature Selection Methods Used**:
- **Random Forest Feature Importance**: Identifies most important features based on tree splits
- **Univariate Feature Selection (ANOVA F-test)**: Uses statistical tests to find features with highest F-scores
- **Correlation Analysis**: Identifies features with highest correlation to target

### **Key Findings**:
- **5 features** are consistently important across all 3 methods
- **Packet size and length** features are most critical for intrusion detection
- **Window size** and **segment characteristics** are highly predictive
- **Flow statistics** (packets/s, bytes/s) are important discriminators

## 📊 Data Preprocessing

1. **Data Loading**: Combines multiple CICIDS2017 files
2. **Label Encoding**: Converts attack names to numerical labels
3. **Data Cleaning**: Handles missing values and infinite values
4. **Normalization**: MinMaxScaler for feature scaling
5. **Train-Test Split**: 70% training, 30% testing

## 🛠️ Technical Implementation

### Dependencies
- pandas, numpy, scikit-learn
- tensorflow/keras (for ANN)
- matplotlib, seaborn (for visualization)
- joblib (for model persistence)

### Key Functions
- `combine_datasets()`: Merges multiple dataset files
- `run_traditional_models()`: Trains ML models
- `select_best_model()`: Compares and selects best model
- `load_best_model()`: Loads trained model for inference

## 📋 Usage Examples

### Basic Prediction
```python
import joblib
model = joblib.load('best_model_decision_tree.joblib')
result = model.predict(your_network_data)
```

### Get Prediction Probabilities
```python
probabilities = model.predict_proba(your_network_data)
confidence = max(probabilities[0])
```

### Batch Prediction
```python
predictions = model.predict(batch_of_data)
for i, pred in enumerate(predictions):
    label = "Normal" if pred == 0 else "Anormal"
    print(f"Sample {i}: {label}")
```

## 🎯 Key Achievements

✅ **High Accuracy**: 99.62% accuracy on intrusion detection  
✅ **Fast Training**: Decision tree trains in ~2 seconds  
✅ **Small Model**: Only 9.6KB file size  
✅ **Easy Deployment**: Simple joblib loading  
✅ **Comprehensive Dataset**: 2.8M samples with 15 attack types  
✅ **Multiple Models**: 4 different ML algorithms compared  
✅ **Feature Selection**: Identified top 5 most important features  

## 🔮 Future Improvements

- Multi-class classification (detect specific attack types)
- Real-time streaming prediction
- Model ensemble methods
- Deep learning architectures
- Feature importance analysis
- Model interpretability tools

## 📚 References

- CICIDS2017 Dataset: [https://www.unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html)
- Scikit-learn Documentation: [https://scikit-learn.org/](https://scikit-learn.org/)
- Joblib Documentation: [https://joblib.readthedocs.io/](https://joblib.readthedocs.io/)

---

**🏆 Best Model**: Decision Tree with 99.62% accuracy  
**📁 Model File**: `best_model_decision_tree.joblib`  
**🚀 Ready for Deployment**: Yes!  

*This project successfully demonstrates machine learning for network intrusion detection using the comprehensive CICIDS2017 dataset.*
