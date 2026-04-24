import pandas as pd
import joblib
from sklearn.metrics import classification_report

data = pd.read_csv("data/dataset.csv")

X = data.iloc[:, :-1]
y = data.iloc[:, -1]

model = joblib.load("models/random_forest.pkl")

pred = model.predict(X)

print(classification_report(y,pred))