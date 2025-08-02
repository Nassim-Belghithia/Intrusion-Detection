# -*- coding: utf-8 -*-
"""
Fixed Feature Selection for CICIDS2017
This script runs feature selection methods properly
"""

import pandas as pd
import numpy as np
import featureSelection
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import MinMaxScaler
import matplotlib.pyplot as plt

def clean_data(X, y):
    """Clean the data by handling infinite values and NaN"""
    print("Cleaning data...")
    
    # Convert to numpy arrays if needed
    X = np.array(X)
    y = np.array(y)
    
    # Handle infinite values
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    
    # Replace very large values with median
    for col in range(X.shape[1]):
        col_data = X[:, col]
        median_val = np.median(col_data)
        # Replace values that are too large (more than 10x the median)
        large_threshold = median_val * 10
        X[:, col] = np.where(np.abs(col_data) > large_threshold, median_val, col_data)
    
    print(f"Data cleaned. X shape: {X.shape}, y shape: {y.shape}")
    return X, y

def run_feature_selection_fixed():
    """Run feature selection methods with proper data handling"""
    print("=== Feature Selection (Fixed) ===")
    
    try:
        # Load the combined dataset
        print("Loading combined dataset...")
        dataset = pd.read_csv('combined_cicids2017.csv')
        
        # Get feature names (all columns except the last one which is the label)
        feature_names = dataset.columns[:-1].tolist()
        print(f"Number of features: {len(feature_names)}")
        
        # Prepare data for feature selection
        X = dataset.iloc[:, :-1].values  # All features
        y = dataset.iloc[:, -1].values   # Labels
        
        # Convert labels to binary (Normal vs Anormal)
        y_binary = np.where(y == 'BENIGN', 0, 1)
        
        print(f"X shape: {X.shape}")
        print(f"y shape: {y_binary.shape}")
        print(f"Unique labels in y: {np.unique(y_binary)}")
        
        # Clean the data
        X_clean, y_clean = clean_data(X, y_binary)
        
        # Use a smaller subset for faster processing
        subset_size = min(50000, len(X_clean))
        indices = np.random.choice(len(X_clean), subset_size, replace=False)
        X_subset = X_clean[indices]
        y_subset = y_clean[indices]
        
        print(f"Using subset: {len(X_subset)} samples for feature selection")
        
        # Normalize the data
        scaler = MinMaxScaler()
        X_subset_scaled = scaler.fit_transform(X_subset)
        
        # Method 1: Random Forest Feature Importance
        print("\n1. Random Forest Feature Importance...")
        rf = RandomForestClassifier(n_estimators=50, random_state=0)
        rf.fit(X_subset_scaled, y_subset)
        
        # Get feature importance scores
        feature_importance = rf.feature_importances_
        feature_importance_df = pd.DataFrame({
            'Feature': feature_names,
            'Importance': feature_importance
        }).sort_values('Importance', ascending=False)
        
        print("Top 15 most important features:")
        print(feature_importance_df.head(15))
        
        # Save feature importance results
        feature_importance_df.to_csv('feature_importance_rf.csv', index=False)
        print("Feature importance saved to 'feature_importance_rf.csv'")
        
        # Method 2: Univariate Feature Selection (ANOVA F-test)
        print("\n2. Univariate Feature Selection (ANOVA F-test)...")
        selector = SelectKBest(score_func=f_classif, k='all')
        selector.fit(X_subset_scaled, y_subset)
        
        # Get feature scores
        feature_scores = selector.scores_
        feature_scores_df = pd.DataFrame({
            'Feature': feature_names,
            'F_Score': feature_scores
        }).sort_values('F_Score', ascending=False)
        
        print("Top 15 features by F-score:")
        print(feature_scores_df.head(15))
        
        # Save F-score results
        feature_scores_df.to_csv('feature_scores_anova.csv', index=False)
        print("Feature F-scores saved to 'feature_scores_anova.csv'")
        
        # Method 3: Correlation-based selection
        print("\n3. Correlation Analysis...")
        # Create a DataFrame with features and target
        df_for_corr = pd.DataFrame(X_subset_scaled, columns=feature_names)
        df_for_corr['target'] = y_subset
        
        # Calculate correlation with target
        correlations = df_for_corr.corr()['target'].abs().sort_values(ascending=False)
        correlation_df = pd.DataFrame({
            'Feature': correlations.index,
            'Correlation': correlations.values
        })
        
        print("Top 15 features by correlation with target:")
        print(correlation_df.head(16))  # 16 to include target itself
        
        # Save correlation results
        correlation_df.to_csv('feature_correlations.csv', index=False)
        print("Feature correlations saved to 'feature_correlations.csv'")
        
        # Create a summary of all methods
        print("\n=== Feature Selection Summary ===")
        
        # Get top 10 features from each method
        top_rf = feature_importance_df.head(10)['Feature'].tolist()
        top_anova = feature_scores_df.head(10)['Feature'].tolist()
        top_corr = correlation_df.head(11)['Feature'].tolist()  # 11 to exclude target
        top_corr = [f for f in top_corr if f != 'target']
        
        print("Top 10 features by Random Forest Importance:")
        print(top_rf)
        
        print("\nTop 10 features by ANOVA F-score:")
        print(top_anova)
        
        print("\nTop 10 features by Correlation:")
        print(top_corr[:10])
        
        # Find common features across methods
        common_features = set(top_rf) & set(top_anova) & set(top_corr[:10])
        print(f"\nFeatures common to all 3 methods: {len(common_features)}")
        print(list(common_features))
        
        # Save summary
        with open('feature_selection_summary.txt', 'w') as f:
            f.write("Feature Selection Summary\n")
            f.write("=" * 30 + "\n\n")
            f.write("Top 10 features by Random Forest Importance:\n")
            f.write(str(top_rf) + "\n\n")
            f.write("Top 10 features by ANOVA F-score:\n")
            f.write(str(top_anova) + "\n\n")
            f.write("Top 10 features by Correlation:\n")
            f.write(str(top_corr[:10]) + "\n\n")
            f.write(f"Common features across all methods: {list(common_features)}\n")
        
        print("\nFeature selection summary saved to 'feature_selection_summary.txt'")
        
        return True
        
    except Exception as e:
        print(f"Error in feature selection: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Main function"""
    print("CICIDS2017 Feature Selection (Fixed)")
    print("=" * 50)
    
    success = run_feature_selection_fixed()
    
    if success:
        print("\n✅ Feature selection completed successfully!")
        print("Files created:")
        print("- feature_importance_rf.csv")
        print("- feature_scores_anova.csv") 
        print("- feature_correlations.csv")
        print("- feature_selection_summary.txt")
    else:
        print("\n❌ Feature selection failed!")

if __name__ == "__main__":
    main() 