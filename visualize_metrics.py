import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

from sklearn.metrics import confusion_matrix

print("Loading dataset...")

data = pd.read_csv("data/dataset.csv")

X = data.iloc[:, :-1]
y = data.iloc[:, -1]

print("Loading model...")

model = joblib.load("models/random_forest.pkl")

print("Predicting...")

pred = model.predict(X)

print("Generating confusion matrix...")

cm = confusion_matrix(y, pred)

plt.figure()

sns.heatmap(cm, annot=True, fmt="d")

plt.title("Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("Actual")

plt.show()