
import json
from io import BytesIO
from pathlib import Path

import joblib
import pandas as pd

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from scipy.sparse import csr_matrix, hstack

# --------------------------------------------------
# 1. INITIALIZE API
# --------------------------------------------------

app = FastAPI(title="Hybrid Network Intrusion Detection API")

BASE_DIR = Path(__file__).resolve().parent

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --------------------------------------------------
# 2. LOAD TRAINED MODEL ARTIFACTS
# --------------------------------------------------

hybrid_rf = joblib.load(
    BASE_DIR / "hybrid_random_forest.pkl"
)

isolation_model = joblib.load(
    BASE_DIR / "isolation_forest.pkl"
)

preprocessor = joblib.load(
    BASE_DIR / "preprocessor.pkl"
)

expected_columns = list(
    preprocessor.feature_names_in_
)

excluded_columns = ["id", "attack_cat", "label"]

# --------------------------------------------------
# 3. LOAD TEST DATASET
# --------------------------------------------------

test_df = pd.read_csv(
    BASE_DIR / "UNSW_NB15_testing-set.csv"
)

# --------------------------------------------------
# 4. COMMON HYBRID PREDICTION PIPELINE
# --------------------------------------------------

def prepare_batch(df):

    df = df.drop(
        columns=excluded_columns,
        errors="ignore"
    )

    missing = [
        col for col in expected_columns
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required features: {missing}"
        )

    # Maintain the exact training feature order
    df = df[expected_columns]

    # Encode original features
    encoded = preprocessor.transform(df)

    # Isolation Forest anomaly score
    anomaly_scores = -isolation_model.decision_function(
        csr_matrix(encoded)
    )

    # Combine encoded features and anomaly score
    hybrid_features = hstack([
        encoded,
        csr_matrix(anomaly_scores.reshape(-1, 1))
    ]).tocsr()

    return hybrid_features, anomaly_scores

def get_attack_probabilities(processed):

    probabilities = hybrid_rf.predict_proba(processed)

    attack_index = list(
        hybrid_rf.classes_
    ).index(1)

    return probabilities[:, attack_index]

# --------------------------------------------------
# 5. HOME ROUTE
# --------------------------------------------------

@app.get("/")
def home():

    return {
        "message": "Hybrid Network Intrusion Detection API is running"
    }

# --------------------------------------------------
# 6. SINGLE RECORD PREDICTION
# --------------------------------------------------

@app.post("/predict")
def predict(data: dict):

    try:

        df = pd.DataFrame([data])

        processed, anomaly_scores = prepare_batch(df)

        prediction = int(
            hybrid_rf.predict(processed)[0]
        )

        probabilities = hybrid_rf.predict_proba(processed)[0]

        attack_index = list(
            hybrid_rf.classes_
        ).index(1)

        confidence = round(
            float(max(probabilities)) * 100, 2
        )

        attack_probability = round(
            float(probabilities[attack_index]) * 100, 2
        )

        result = (
            "ATTACK" if prediction == 1 else "NORMAL"
        )

        feature_names = list(
            preprocessor.get_feature_names_out()
        ) + ["isolation_anomaly_score"]

        importance = dict(
            zip(
                feature_names,
                hybrid_rf.feature_importances_
            )
        )

        top_features = sorted(
            importance.items(),
            key=lambda item: item[1],
            reverse=True
        )[:5]

        return {
            "prediction": prediction,
            "result": result,
            "confidence": confidence,
            "attack_probability": attack_probability,
            "anomaly_score": round(
                float(anomaly_scores[0]), 6
            ),
            "important_features": [
                {
                    "feature": feature,
                    "importance": round(float(score), 4)
                }
                for feature, score in top_features
            ]
        }

    except (ValueError, KeyError) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

# --------------------------------------------------
# 7. EXISTING TEST DATASET ANALYSIS
# --------------------------------------------------

@app.get("/analyze")
def analyze(n: int = 200, seed: int = 42):

    try:

        n = max(1, min(n, 1000))

        batch = test_df.sample(
            n=n,
            random_state=seed
        )

        actual = batch["label"].astype(int).tolist()

        categories = batch["attack_cat"].astype(str).tolist()

        record_ids = batch["id"].astype(int).tolist()

        traffic = batch.drop(
            columns=excluded_columns,
            errors="ignore"
        )

        processed, anomaly_scores = prepare_batch(traffic)

        predicted = hybrid_rf.predict(
            processed
        ).astype(int).tolist()

        probabilities = get_attack_probabilities(processed)

        fields = json.loads(
            traffic.to_json(orient="records")
        )

        records = []

        for i in range(len(fields)):

            records.append({
                "record_id": record_ids[i],
                "proto": fields[i]["proto"],
                "service": fields[i]["service"],
                "state": fields[i]["state"],
                "predicted": predicted[i],
                "attack_probability": round(
                    float(probabilities[i]) * 100, 1
                ),
                "anomaly_score": round(
                    float(anomaly_scores[i]), 6
                ),
                "actual_label": actual[i],
                "actual_category": categories[i],
                "features": fields[i]
            })

        pairs = list(zip(predicted, actual))

        tp = sum(1 for p, a in pairs if p == 1 and a == 1)
        fp = sum(1 for p, a in pairs if p == 1 and a == 0)
        tn = sum(1 for p, a in pairs if p == 0 and a == 0)
        fn = sum(1 for p, a in pairs if p == 0 and a == 1)

        return {
            "summary": {
                "total": n,
                "predicted_attack": tp + fp,
                "predicted_normal": tn + fn,
                "actual_attack": tp + fn,
                "actual_normal": tn + fp,
                "correct": tp + tn,
                "true_positive": tp,
                "false_positive": fp,
                "true_negative": tn,
                "false_negative": fn
            },
            "records": records
        }

    except (ValueError, KeyError) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

# --------------------------------------------------
# 8. NEW CSV UPLOAD ANALYSIS
# --------------------------------------------------


# --------------------------------------------------
# 8. NEW CSV UPLOAD ANALYSIS
# --------------------------------------------------

@app.post("/analyze-upload")
async def analyze_upload(file: UploadFile = File(...)):

    try:
        # Check filename
        if not file.filename or not file.filename.lower().endswith(".csv"):
            raise HTTPException(
                status_code=400,
                detail="Please upload a CSV file."
            )

        # Read uploaded file
        contents = await file.read()

        if not contents:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty."
            )

        # Limit file size to 25 MB
        if len(contents) > 25 * 1024 * 1024:
            raise HTTPException(
                status_code=400,
                detail="File size must not exceed 25 MB."
            )

        # Convert CSV into DataFrame
        df = pd.read_csv(BytesIO(contents))

        if df.empty:
            raise HTTPException(
                status_code=400,
                detail="The CSV contains no records."
            )

        if len(df) > 100000:
            raise HTTPException(
                status_code=400,
                detail="Maximum upload limit is 100,000 rows."
            )

        # Preserve IDs or generate row numbers
        if "id" in df.columns:
            record_ids = df["id"].tolist()
        else:
            record_ids = list(range(1, len(df) + 1))

        # Check whether actual labels exist
        has_labels = "label" in df.columns
        actual = None

        if has_labels:
            labels = pd.to_numeric(
                df["label"],
                errors="raise"
            )

            if labels.isna().any() or not labels.isin([0, 1]).all():
                raise ValueError(
                    "The label column must contain only 0 and 1."
                )

            actual = labels.astype(int).tolist()

        # Read attack categories if available
        categories = None

        if "attack_cat" in df.columns:
            categories = (
                df["attack_cat"]
                .fillna("Unknown")
                .astype(str)
                .tolist()
            )

        # Run hybrid prediction pipeline
        processed, anomaly_scores = prepare_batch(df)

        predicted = hybrid_rf.predict(
            processed
        ).astype(int).tolist()

        probabilities = get_attack_probabilities(processed)

        # Build individual prediction records
        records = []

        for i in range(len(df)):
            records.append({
                "record_id": str(record_ids[i]),
                "proto": str(df.iloc[i].get("proto", "—")),
                "service": str(df.iloc[i].get("service", "—")),
                "state": str(df.iloc[i].get("state", "—")),

                "predicted": predicted[i],

                "result": (
                    "ATTACK" if predicted[i] == 1 else "NORMAL"
                ),

                "attack_probability": round(
                    float(probabilities[i]) * 100, 1
                ),

                "anomaly_score": round(
                    float(anomaly_scores[i]), 6
                ),

                "actual_label": (
                    actual[i] if actual is not None else None
                ),

                "actual_category": (
                    categories[i] if categories is not None else None
                )
            })

        # Prediction summary
        total = len(records)
        attack_count = sum(predicted)

        summary = {
            "total": total,
            "predicted_attack": attack_count,
            "predicted_normal": total - attack_count
        }

        # Calculate evaluation metrics only when actual labels exist
        if actual is not None:

            pairs = list(zip(predicted, actual))

            tp = sum(
                1 for p, a in pairs if p == 1 and a == 1
            )

            fp = sum(
                1 for p, a in pairs if p == 1 and a == 0
            )

            tn = sum(
                1 for p, a in pairs if p == 0 and a == 0
            )

            fn = sum(
                1 for p, a in pairs if p == 0 and a == 1
            )

            # Calculate performance metrics
            accuracy = (tp + tn) / total if total else 0

            precision = (
                tp / (tp + fp)
                if (tp + fp) else 0
            )

            recall = (
                tp / (tp + fn)
                if (tp + fn) else 0
            )

            f1_score = (
                2 * precision * recall / (precision + recall)
                if (precision + recall) else 0
            )

            # Add evaluation results to summary
            summary.update({
                "actual_attack": tp + fn,
                "actual_normal": tn + fp,

                "correct": tp + tn,

                "true_positive": tp,
                "false_positive": fp,
                "true_negative": tn,
                "false_negative": fn,

                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1_score": f1_score
            })

        # Return results to React frontend
        return {
            "filename": file.filename,
            "has_labels": has_labels,
            "summary": summary,
            "records": records
        }

    except HTTPException:
        raise

    except (
        ValueError,
        KeyError,
        pd.errors.ParserError,
        UnicodeDecodeError
    ) as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    finally:
        await file.close()
