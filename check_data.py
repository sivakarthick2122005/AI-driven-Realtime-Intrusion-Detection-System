import pandas as pd

data = pd.read_csv("data/dataset.csv")

print(data.head())
print("\nShape:", data.shape)
print("\nAny null values:\n", data.isnull().sum())