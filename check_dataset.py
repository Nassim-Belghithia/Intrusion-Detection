import pandas as pd
import os

def check_datasets():
    """Check all dataset files and their labels"""
    files = [f for f in os.listdir('MachineLearningCVE') if f.endswith('.csv')]
    
    print("Available dataset files:")
    print("=" * 50)
    
    for file in files:
        try:
            data = pd.read_csv(f'MachineLearningCVE/{file}')
            labels = data.iloc[:, -1].unique()
            print(f"{file}:")
            print(f"  Shape: {data.shape}")
            print(f"  Labels: {labels}")
            print(f"  Label counts:")
            print(data.iloc[:, -1].value_counts())
            print("-" * 30)
        except Exception as e:
            print(f"Error reading {file}: {e}")

if __name__ == "__main__":
    check_datasets() 