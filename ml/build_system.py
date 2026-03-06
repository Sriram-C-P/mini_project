import pandas as pd
import numpy as np
import joblib
import os
import sys

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score

DATA_FILE = 'dataset.csv'
from sklearn.model_selection import GridSearchCV

MODEL_FILE = os.path.join(os.path.dirname(__file__), "hybrid_model.pkl")

def initialize_system():
    print("--- SYSTEM INITIALIZATION ---")
    
    data_path = os.path.join(os.path.dirname(__file__), DATA_FILE)
    if not os.path.exists(data_path):
        print(f"[!] Error: {data_path} not found.")
        sys.exit()

    print(f"Loading {data_path}...")
    data = pd.read_csv(data_path)

    if 'id' in data.columns:
        data = data.drop(columns=['id'])
        
    if 'index' in data.columns:
        data = data.drop(columns=['index'])

    X = data.drop('Result', axis=1)
    y = data['Result'].map({-1: 0, 1: 1}) 

    print(f"Training on {X.shape[1]} features.")

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    rf = RandomForestClassifier(random_state=42)
    xgb = XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=42)

    model = VotingClassifier(estimators=[('rf', rf), ('xgb', xgb)], voting='soft')
    
    print("Performing Hyperparameter Tuning with GridSearchCV...")
    params = {
        'rf__n_estimators': [50, 100],
        'xgb__n_estimators': [50, 100],
        'xgb__learning_rate': [0.1, 0.2]
    }
    grid = GridSearchCV(estimator=model, param_grid=params, cv=3, scoring='accuracy', n_jobs=-1)
    grid.fit(X_train, y_train)
    
    print("Best parameters:", grid.best_params_)
    best_model = grid.best_estimator_

    predictions = best_model.predict(X_test)
    acc = accuracy_score(y_test, predictions)
    print(f"Model Accuracy (After Tuning): {acc*100:.2f}%")

    joblib.dump(best_model, MODEL_FILE)
    print(f"Success: Model saved to {MODEL_FILE}")

if __name__ == "__main__":
    initialize_system()