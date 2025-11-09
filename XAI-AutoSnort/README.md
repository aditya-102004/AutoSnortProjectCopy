# XAI-AutoSnort: An Automated Snort Rule Generator using Explainable AI

This project is a B.Tech capstone project that transforms a passive AI-based Intrusion Detection System (IDS) into an active defense system. It uses Explainable AI (XAI) to understand why a threat is detected and automatically generates a defensive Snort rule to block it.

## Key Features

- **AI-Powered Detection:** Uses a trained Random Forest model to classify network traffic.
- **XAI-Driven Explanations:** Integrates LIME to explain the 'why' behind each prediction.
- **Automated Rule Generation:** A custom engine parses the XAI output to create valid Snort rules.
- **Rule Validation:** Automatically tests generated rules against test datasets to calculate their effectiveness.
- **Performance Analysis:** Quantifies the time saved by automation compared to manual rule creation.

## Project Structure

```
/XAI-AutoSnort/
|-- /app/
|   |-- /static/
|   |   |-- style.css
|   |-- /templates/
|   |   |-- index.html
|   |-- __init__.py
|   |-- app.py
|   |-- validator.py
|   |-- performance.py
|-- /model/
|   |-- random_forest_model.pkl
|   |-- scaler.pkl
|   |-- encoder.pkl
|   |-- feature_names.pkl
|-- /notebooks/
|   |-- NSL_KDD_Preprocessing.ipynb
|-- /datasets/
|   |-- malicious_test_set.csv
|   |-- benign_test_set.csv
|-- .gitignore
|-- requirements.txt
|-- README.md
```

## How to Run

1. **Clone the repository:**
   `git clone <your-repo-url>`
2. **Install dependencies:**
   `pip install -r XAI-AutoSnort/requirements.txt`
3. **Run the Flask application:**
   `python XAI-AutoSnort/app/app.py`
4. Open your browser and navigate to `http://127.0.0.1:5000`.

### Notes
- The app expects model artifacts under `XAI-AutoSnort/model/` and test CSVs under `XAI-AutoSnort/datasets/`.
- The `/analyze` route powers the UI; `/predict` is available for JSON API usage.
- The validation module extracts a simple threshold rule from the rule content (e.g., `serror_rate > 0.9`) and computes Detection Rate and False Positive Rate.
- Performance analysis compares automated generation time against a 30-minute manual benchmark. 