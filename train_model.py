import pandas as pd
import numpy as np
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


# Load Data

data = pd.read_csv("data/dataset.csv")


#CLEAN DATA (CRITICAL FIX)


# Replace infinity with NaN
data.replace([np.inf, -np.inf], np.nan, inplace=True)

# Drop rows with NaN
data.dropna(inplace=True)


# Split features & label

X = data.drop("label", axis=1)
y = data["label"]


# Scaling

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)


# Train/Test split

X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.2, random_state=42
)


# Model

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=10
)

model.fit(X_train, y_train)

accuracy = model.score(X_test, y_test)

# Save

joblib.dump(model, "models/random_forest.pkl")
joblib.dump(scaler, "models/scaler.pkl")

print("Model trained successfully")
print("Accuracy:", accuracy)