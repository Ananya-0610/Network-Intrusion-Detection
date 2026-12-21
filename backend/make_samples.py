"""
Builds ../src/samples.json for the React app.

Run from the backend folder (with the venv active):
    python make_samples.py

It picks real records from UNSW_NB15_testing-set.csv:
  - mostly records the model classifies correctly
  - ONE record the model gets wrong (shown honestly in the demo)
The true label and attack category are stored next to each record
ONLY for comparison on screen. They are never sent to the model.
"""
import json
import random

import pandas as pd

import main  # loads the model, encoder and selected features

df = pd.read_csv("UNSW_NB15_testing-set.csv")
DROP_COLS = ["id", "attack_cat", "label"]

# (attack_cat in the dataset, how many correctly classified rows to pick)
PLAN = [
    ("Normal", 3),
    ("Generic", 1),
    ("Exploits", 1),
    ("Fuzzers", 1),
    ("DoS", 1),
    ("Reconnaissance", 1),
]


def predict(record):
    return int(main.model.predict(main.prepare_input(record))[0])


def make_entry(row, record, predicted):
    return {
        "truth_label": int(row["label"]),
        "truth_category": str(row["attack_cat"]),
        "record": record,
    }


samples = []

for cat, wanted in PLAN:
    rows = df[df.attack_cat == cat].sample(frac=1, random_state=7)
    found = 0
    for _, row in rows.iterrows():
        record = json.loads(row.drop(DROP_COLS).to_json())
        pred = predict(record)
        if pred == int(row["label"]):
            samples.append(make_entry(row, record, pred))
            found += 1
        if found == wanted:
            break
    print(cat, "->", found, "correctly classified record(s) picked")

# One Normal record that the model wrongly flags as ATTACK (false positive)
rows = df[df.label == 0].sample(frac=1, random_state=11)
for _, row in rows.iterrows():
    record = json.loads(row.drop(DROP_COLS).to_json())
    if predict(record) == 1:
        samples.append(make_entry(row, record, 1))
        print("Added 1 false-positive example (Normal record flagged as ATTACK)")
        break

# Shuffle so the order does not reveal the answers, then number them
random.Random(3).shuffle(samples)
for i, s in enumerate(samples, start=1):
    s["id"] = i
    s["title"] = f"Record {i}"

with open("../src/samples.json", "w") as f:
    json.dump(samples, f, indent=1)

print("Saved", len(samples), "records to ../src/samples.json")
