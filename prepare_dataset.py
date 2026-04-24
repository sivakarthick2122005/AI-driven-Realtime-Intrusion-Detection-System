import os
import urllib.request
import pandas as pd
import numpy as np
from sklearn.preprocessing import MinMaxScaler
import joblib

# Constants
DATA_DIR = "data"
TRAIN_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
TEST_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"
TRAIN_FILE = os.path.join(DATA_DIR, "KDDTrain+.txt")
TEST_FILE = os.path.join(DATA_DIR, "KDDTest+.txt")

# The 41 features of NSL-KDD + label + difficulty score
COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty"
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]

def download_file(url, filepath):
    if not os.path.exists(filepath):
        print(f"Downloading {url} to {filepath}...")
        urllib.request.urlretrieve(url, filepath)
        print("Download complete.")
    else:
        print(f"File {filepath} already exists.")

def preprocess_data():
    os.makedirs(DATA_DIR, exist_ok=True)
    
    # 1. Download
    download_file(TRAIN_URL, TRAIN_FILE)
    
    # 2. Load
    print("Loading data...")
    df = pd.read_csv(TRAIN_FILE, names=COLUMNS)
    
    # Drop difficulty score (not useful for prediction)
    df.drop('difficulty', axis=1, inplace=True)
    
    # 3. Label encoding (Normal = 0, Attack = 1)
    # The NSL-KDD dataset has various specific attacks, we'll map all non-'normal' to 1
    df['label'] = df['label'].apply(lambda x: 0 if x == 'normal' else 1)
    
    # 4. One-Hot Encoding for categorical features
    print("Encoding categorical features...")
    df = pd.get_dummies(df, columns=CATEGORICAL_COLS)
    
    # 5. Extract Feature and Targets
    y = df['label'].values
    X_df = df.drop('label', axis=1)
    
    # Save the feature columns so we can enforce them during real-time prediction
    feature_deps = X_df.columns.tolist()
    joblib.dump(feature_deps, os.path.join(DATA_DIR, "feature_columns.pkl"))
    
    # 6. Normalize numerical features
    print("Scaling features...")
    scaler = MinMaxScaler()
    X_scaled = scaler.fit_transform(X_df)
    joblib.dump(scaler, os.path.join(DATA_DIR, "scaler.pkl"))
    
    # 7. Save Processed Dataset (to be loaded by train_lstm.py)
    # For easier handling, we save the fully processed data as CSV or npy
    # Since CSV can be huge with many columns, we save scaled features & labels
    processed_df = pd.DataFrame(X_scaled, columns=feature_deps)
    processed_df['label'] = y
    
    save_path = os.path.join(DATA_DIR, "processed_dataset.csv")
    print(f"Saving processed dataset to {save_path}...")
    processed_df.to_csv(save_path, index=False)
    print("Data preparation complete! Total features:", len(feature_deps))

if __name__ == "__main__":
    preprocess_data()
