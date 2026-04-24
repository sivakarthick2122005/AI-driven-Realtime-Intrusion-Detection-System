import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import LSTM, Dense, Dropout

# Constants
DATA_PATH = os.path.join("data", "processed_dataset.csv")
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "lstm_model.keras")

def build_model(input_shape):
    model = Sequential()
    model.add(LSTM(64, input_shape=input_shape, return_sequences=True))
    model.add(Dropout(0.2))
    model.add(LSTM(32))
    model.add(Dropout(0.2))
    model.add(Dense(16, activation='relu'))
    model.add(Dense(1, activation='sigmoid'))  # Binary classification (Normal vs Attack)
    
    model.compile(loss='binary_crossentropy', optimizer='adam', metrics=['accuracy'])
    return model

def train_model():
    print(f"Loading preprocessed dataset from {DATA_PATH}...")
    df = pd.read_csv(DATA_PATH)
    
    # Split features and labels
    y = df['label'].values
    X = df.drop('label', axis=1).values
    
    # LSTM requires input shape (samples, time_steps, features)
    time_steps = 1
    features_count = X.shape[1]
    X_reshaped = X.reshape(X.shape[0], time_steps, features_count)
    
    print(f"Data shape after reshaping for LSTM: {X_reshaped.shape}")
    
    # Split into train/test
    X_train, X_test, y_train, y_test = train_test_split(X_reshaped, y, test_size=0.2, random_state=42)
    
    # Build
    model = build_model((time_steps, features_count))
    model.summary()
    
    # Train
    print("Starting training...")
    # Using 5 epochs for speed. Can be increased for better performance.
    # A batch size of 256 speeds up training heavily
    history = model.fit(X_train, y_train, epochs=5, batch_size=256, validation_split=0.1)
    
    # Evaluate
    print("Evaluating model on test set...")
    loss, accuracy = model.evaluate(X_test, y_test)
    print(f"Test Loss: {loss:.4f}, Test Accuracy: {accuracy:.4f}")
    
    # Predictions
    y_pred = (model.predict(X_test) > 0.5).astype("int32")
    print(classification_report(y_test, y_pred, target_names=["Normal", "Attack"]))
    
    # Save Model
    os.makedirs(MODEL_DIR, exist_ok=True)
    print(f"Saving model to {MODEL_PATH}...")
    model.save(MODEL_PATH)
    print("Model saved successfully.")

if __name__ == "__main__":
    train_model()
