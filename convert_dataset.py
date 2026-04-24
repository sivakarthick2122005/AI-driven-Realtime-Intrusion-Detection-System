import pandas as pd

data = pd.read_csv("data/raw_dataset.csv")

print("Columns in dataset:")
print(data.columns)

# --- Adjust based on your dataset ---
# Example fallback logic

# Try to detect useful columns automatically

numeric_cols = data.select_dtypes(include=['int64','float64']).columns

print("\nNumeric columns detected:", numeric_cols)

# Use first few numeric columns (temporary approach)

data["packet_count"] = data[numeric_cols[0]]
data["total_bytes"] = data[numeric_cols[1]]
data["avg_packet_size"] = data[numeric_cols[2]]
data["duration"] = data[numeric_cols[3]]
data["avg_packet_size"] = data["total_bytes"] / data["packet_count"]
# Label handling
if "label" in data.columns:
    label_col = "label"
else:
    label_col = data.columns[-1]  # assume last column is label

new_data = data[[
    "packet_count",
    "total_bytes",
    "avg_packet_size",
    "duration",
    label_col
]]

new_data.columns = [
    "packet_count",
    "total_bytes",
    "avg_packet_size",
    "duration",
    "label"
]

new_data.to_csv("data/dataset.csv", index=False)

print("\nConversion complete!")