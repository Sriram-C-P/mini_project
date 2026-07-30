# PhishGuard

PhishGuard is a machine learning-powered tool built to detect phishing websites in real-time. Instead of relying on traditional static blacklists (which miss zero-day threats), it actively analyzes 30 different structural and network features of a URL to assign a live risk score. 

Under the hood, it relies on a hybrid ensemble model combining Random Forest and XGBoost, all tied together with a Python REST API and a custom web dashboard.

---

## How It's Built

Here is a quick look at how the project is structured:

* **Machine Learning (`/ml`):** The brain of the operation. It uses a Voting Classifier (combining Random Forest and XGBoost) to evaluate incoming URL and HTML features.
* **Backend API (`app.py`):** A Flask-based REST API that extracts features from live websites, asks the ML model for a prediction, and logs the scan history into a local SQLite database.
* **Web Dashboard (`/frontend`):** A lightweight, vanilla HTML/CSS/JS interface served by Flask. It gives users a clean command center to manually scan URLs and view aggregate threat statistics.

---

## What You Need

Before getting started, just make sure you have the following installed on your machine:
* Python 3.8 or higher
* Git (optional, if you want to clone the repository)

---

## Running the Project Locally

I've tried to keep the setup as straightforward as possible. Follow these steps to get the environment running.

### 1. Install Dependencies
Open your terminal in the root directory of the project and install the required Python packages:
```bash
pip install -r requirements.txt
2. Train the Machine Learning Model
To keep the repository lightweight, the actual trained model file isn't included. You will need to generate it locally using a dataset.

Download the dataset.csv file from Kaggle: Phishing Dataset

Place that dataset.csv file directly inside the ml/ folder.

Run the build script. This will train the hybrid model and generate the hybrid_model.pkl file for the backend to use:

Bash
python ml/build_system.py
3. Start the Backend Server
Once the model is trained and saved, you can boot up the Flask backend. From the root directory, run:

Bash
python app.py
If everything went well, the server should now be running locally on port 5000.

Using PhishGuard
With the Flask server running, open your browser and navigate to http://localhost:5000.

From the dashboard, you can paste any suspicious URL into the input field and hit Scan. The backend will scrape the site, extract its features, and run it through the ML model. The UI will then break down the risk score, show the model's confidence level, and flag exactly which features (like a missing SSL certificate or a suspicious domain age) triggered the warning.

You can also scroll down to the history section to view your past scans and overall detection statistics.