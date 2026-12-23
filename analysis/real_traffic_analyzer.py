import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CSV_FILE = BASE_DIR / "actual_packets.csv"

df = pd.read_csv(CSV_FILE)

print("=" * 60)
print("       NetSentry - Real Traffic Intelligence")
print("=" * 60)

print(f"\nTotal packets analysed: {len(df)}")

print("\nPROTOCOL DISTRIBUTION")
print(df["Protocol"].value_counts())

print("\nTOP SOURCE IP ADDRESSES")
print(df["Source IP"].value_counts().head(5))

print("\nTOP DESTINATION IP ADDRESSES")
print(df["Destination IP"].value_counts().head(5))

print("\nTOP DESTINATION PORTS")
print(df["Destination Port"].value_counts().head(10))

print("\nTCP FLAG DISTRIBUTION")
print(df["TCP Flags"].value_counts())

print("\nReal traffic analysis completed!")