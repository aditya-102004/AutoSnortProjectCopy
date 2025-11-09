from flask import Flask, render_template, request # type: ignore
import pickle
import numpy as np
import os
import shap

app = Flask(__name__)

# --- Load the NEW CIC-IDS-2017 Model and Artifacts ---
MODEL_PATH = os.path.join(os.path.dirname(__file__), '..', 'model_cic')

try:
    with open(os.path.join(MODEL_PATH, 'random_forest_model_cic.pkl'), 'rb') as f:
        model = pickle.load(f)
    with open(os.path.join(MODEL_PATH, 'scaler_cic.pkl'), 'rb') as f:
        scaler = pickle.load(f)
    with open(os.path.join(MODEL_PATH, 'encoder_cic.pkl'), 'rb') as f:
        encoder = pickle.load(f)
    with open(os.path.join(MODEL_PATH, 'feature_names_cic.pkl'), 'rb') as f:
        # feature_names is the CORRECT list of 20 features from your notebook
        feature_names = pickle.load(f)
except Exception as e:
    print(f"CRITICAL ERROR: Could not load model files from {MODEL_PATH}.")
    print(f"Error: {e}")
    print("Please ensure 'random_forest_model_cic.pkl', 'scaler_cic.pkl', 'encoder_cic.pkl', and 'feature_names_cic.pkl' exist.")
    # Set to empty list to avoid crashing on startup
    feature_names = [] 
    model = None

# --- Print the loaded features to the console for verification ---
print("="*50)
print("Flask App is running with the following features:")
print(feature_names)
print("="*50)

# --- Create SHAP Explainer for the model ---
explainer_shap = None
if model:
    try:
        explainer_shap = shap.TreeExplainer(model)
        print("SHAP TreeExplainer initialized successfully.")
    except Exception as e:
        print(f"Warning: Could not initialize SHAP TreeExplainer. {e}")
else:
    print("Model not loaded, SHAP explainer skipped.")


def aggregate_confidence_scores(raw_scores):
    """
    Aggregate DoS subtypes into a single 'DoS' class while keeping other classes as-is.
    """
    aggregated = {}
    for label, prob in raw_scores.items():
        key = str(label)
        # Merge any DoS subtype and DDoS into a single 'DoS' bucket
        if key == 'DDoS' or key == 'DoS' or key.startswith('DoS '):
            aggregated['DoS'] = aggregated.get('DoS', 0.0) + float(prob)
        else:
            aggregated[key] = aggregated.get(key, 0.0) + float(prob)
    return aggregated

def protocol_number_to_name(protocol):
    """Map protocol number to name."""
    mapping = {6: 'tcp', 17: 'udp', 1: 'icmp'}
    # Handle both float (from form) and int
    try:
        protocol_int = int(float(protocol))
    except ValueError:
        return 'tcp' # Default to tcp on error
    
    return mapping.get(protocol_int, 'tcp')

# ====================================================================
# === UPDATED SNORT RULE GENERATION LOGIC ===
# ====================================================================
def generate_snort_rule(predicted_class, top_feature, feature_score, protocol_num=6, sid_start=1200000):
    """
    Generate a more robust, behavior-based Snort rule based on the
    AI's predicted attack class.
    """
    if str(predicted_class).upper() == "BENIGN":
        return None

    # 1. Determine the protocol from the form input
    protocol = protocol_number_to_name(protocol_num)
    
    # 2. Create the base alert and message
    rule_header = f"alert {protocol} any any -> any any"
    rule_msg = (
        f'msg:"[AutoSnort] AI Alert: {predicted_class}. '
        f'Trigger: {top_feature} (score={feature_score:.4f})"; '
    )
    rule_sid = f'sid:{sid_start}; rev:1;'
    
    rule_options = [rule_msg] # Start building the rule options

    # 3. Add smarter, behavior-based logic based on the *predicted class*
    predicted_class_lower = str(predicted_class).lower()
    
    if 'portscan' in predicted_class_lower:
        # --- This is a PortScan ---
        # A real PortScan rule detects a *pattern* (many packets in a short time)
        # 'detection_filter' is perfect for this.
        rule_options.append('classtype:attempted-recon;')
        # Alert if we see 20 packets from one source in 10 seconds
        rule_options.append('detection_filter: track by_src, count 20, seconds 10;')
        
    elif 'dos' in predicted_class_lower:
        # --- This is a Denial of Service (DoS) attack ---
        # A real DoS rule would rate-limit the traffic.
        # 'threshold' is used for this.
        rule_options.append('classtype:denial-of-service;')
        # Alert once, then ignore for 60s from this source
        rule_options.append('threshold: type limit, track by_src, count 1, seconds 60;')

    elif 'bot' in predicted_class_lower or 'infiltration' in predicted_class_lower:
        # --- This is a Bot or Infiltration ---
        # These are harder to generically detect. We can look for common
        # indicators like specific content or flags.
        rule_options.append('classtype:trojan-activity;')
        if protocol == 'tcp':
            rule_options.append('flow:established,to_server;')
        
    else:
        # --- Fallback for other attack types ---
        # Use the original logic as a simple fallback
        rule_options.append('classtype:unknown;')
        if protocol == 'udp':
            rule_options.append('content:"|00 00|"; depth:2;') # Look for null bytes at start
        elif protocol == 'icmp':
            rule_options.append('itype:8;') # e.g., Echo request
    
    # 4. Add the SID and assemble the final rule
    rule_options.append(rule_sid)
    
    # Join all options with semicolons and wrap in parentheses
    final_rule = f"{rule_header} ({' '.join(rule_options)})"
    
    return final_rule
# ====================================================================
# === END OF UPDATED SECTION ===
# ====================================================================


@app.route('/', methods=['GET', 'POST'])
def index():
    if not model or not scaler or not encoder or not feature_names:
        # Handle case where model loading failed at startup
        return render_template('index.html',
                               feature_names=[],
                               error="CRITICAL: Model files are not loaded. Check server logs.",
                               show_results=False)

    if request.method == 'POST':
        try:
            # --- Get the 20 features FOR THE MODEL ---
            missing = [f for f in feature_names if request.form.get(f) is None]
            if missing:
                return render_template('index.html',
                                       feature_names=feature_names,
                                       error=f"Missing inputs for: {', '.join(missing)}",
                                       show_results=False)
            
            input_features = [float(request.form.get(f)) for f in feature_names]

            # --- Get the Protocol SEPARATELY for the Snort Rule ---
            # Ensure protocol is an int (e.g., 6 for TCP) to satisfy type checkers
            try:
                protocol_from_form = int(float(request.form.get('Protocol', 6)))  # Default to 6 (TCP)
            except (ValueError, TypeError):
                protocol_from_form = 6

        except (ValueError, TypeError):
            return render_template('index.html',
                                   feature_names=feature_names,
                                   error="Invalid input. Please ensure all fields contain numeric values.",
                                   show_results=False)

        # Preprocess the 20 features for the model
        input_array = np.array(input_features).reshape(1, -1)
        input_scaled = scaler.transform(input_array)

        # --- Make Prediction ---
        prediction_idx = model.predict(input_scaled)[0]
        raw_model_label = encoder.inverse_transform([prediction_idx])[0]

        # Get prediction probabilities for confidence analysis
        prediction_proba = model.predict_proba(input_scaled)[0]
        raw_confidence_scores = dict(zip(encoder.classes_, prediction_proba))
        confidence_scores = aggregate_confidence_scores(raw_confidence_scores)

        # Decide displayed label based on aggregated scores
        display_label = max(confidence_scores.items(), key=lambda kv: kv[1])[0]
        confidence = float(confidence_scores[display_label]) * 100.0

        # For SHAP, pick the concrete class index
        if display_label == 'DoS':
            dos_labels = [lbl for lbl in raw_confidence_scores.keys() if lbl == 'DDoS' or lbl == 'DoS' or str(lbl).startswith('DoS ')]
            if dos_labels:
                top_dos_label = max(dos_labels, key=lambda lbl: raw_confidence_scores.get(lbl, 0.0))
                concrete_label = top_dos_label
            else:
                concrete_label = raw_model_label
        else:
            concrete_label = display_label

        try:
            concrete_index = list(encoder.classes_).index(concrete_label)
        except ValueError:
            concrete_index = int(prediction_idx)

        # --- Generate Explanation via SHAP ---
        explanation = []
        if explainer_shap:
            try:
                shap_values = explainer_shap.shap_values(input_scaled)
                if isinstance(shap_values, list):
                    class_index = int(concrete_index)
                    contribs = shap_values[class_index][0]
                else:
                    contribs = shap_values[0]

                contribs = np.asarray(contribs).astype(float).reshape(-1)
                
                pairs = list(zip(feature_names, contribs))
                pairs.sort(key=lambda kv: float(abs(kv[1])), reverse=True)
                explanation = [(name, float(score)) for name, score in pairs[:5]]
            except Exception as e:
                print(f"Error during SHAP explanation: {e}")
                explanation = [("SHAP Error", 0.0)]
        else:
            explanation = [("SHAP not initialized", 0.0)]


        # --- Generate Snort Rule only for attacks ---
        snort_rule = None
        prediction = display_label
        if str(prediction).upper() != "BENIGN" and explanation:
            top_feature, top_score = explanation[0]
            
            # Pass the protocol value we saved from the form
            snort_rule = generate_snort_rule(prediction, 
                                             top_feature, 
                                             top_score, 
                                             protocol_num=protocol_from_form)
        elif str(prediction).upper() == "BENIGN":
            snort_rule = "No rule needed for BENIGN traffic."

        return render_template('index.html',
                               feature_names=feature_names,
                               prediction=prediction,
                               confidence=confidence,
                               confidence_scores=confidence_scores,
                               explanation=explanation,
                               snort_rule=snort_rule,
                               show_results=True)

    # For a GET request, just display the page with the dynamic input form
    return render_template('index.html', feature_names=feature_names, show_results=False)


if __name__ == '__main__':
    app.run(debug=True)