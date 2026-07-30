import os
import sys
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.metrics import accuracy_score, classification_report
from xgboost import XGBClassifier

from feature_extractor import FEATURE_NAMES

DATA_FILE = os.path.join(os.path.dirname(__file__), 'dataset.csv')
MODEL_FILE = os.path.join(os.path.dirname(__file__), 'hybrid_model.pkl')

def initialize_system(tune_hyperparams=False):
    print("=" * 55)
    print("  PHISHING DETECTION — HYBRID MODEL TRAINING")
    print("=" * 55)

    if not os.path.exists(DATA_FILE):
        print(f"[!] Error: {DATA_FILE} not found.")
        sys.exit(1)

    print(f"\n[1] Loading {DATA_FILE}...")
    data = pd.read_csv(DATA_FILE)

    for col in ['id', 'Index', 'index']:
        if col in data.columns:
            data = data.drop(columns=[col])

    X = data.drop('Result', axis=1)
    y = data['Result'].map({-1: 0, 1: 1}).fillna(data['Result'])

    # Ensure dataset columns strictly match feature extractor standard schema
    X = X[FEATURE_NAMES]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    best_rf_params = {"max_depth": None, "min_samples_split": 2, "n_estimators": 200}
    best_xgb_params = {"learning_rate": 0.1, "max_depth": 6, "n_estimators": 200}

    print("\n[2] Training Hybrid Voting Classifier (RF + XGBoost)...")
    rf = RandomForestClassifier(**best_rf_params, random_state=42)
    xgb = XGBClassifier(**best_xgb_params, eval_metric='logloss', random_state=42)

    model = VotingClassifier(
        estimators=[('rf', rf), ('xgb', xgb)],
        voting='soft',
        weights=[1, 1]
    )

    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    acc = accuracy_score(y_test, predictions)

    print("\n" + "=" * 55)
    print(f"  ACCURACY  : {acc * 100:.2f}%")
    print("=" * 55)
    print(classification_report(y_test, predictions, target_names=["Legitimate", "Phishing"]))

    joblib.dump(model, MODEL_FILE)
    print(f"\n[✓] Model successfully saved to {MODEL_FILE}")

if __name__ == "__main__":
    tune = "--tune" in sys.argv
    initialize_system(tune_hyperparams=tune)