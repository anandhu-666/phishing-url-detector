from tensorflow.keras.models import load_model
import joblib
import numpy as np
import pandas as pd
import re
from urllib.parse import urlparse, unquote
# Load everything back
kichappan=""
model = load_model('phishing_nn_model.h5')
scaler = joblib.load('scaler.pkl')

try:
    df = pd.read_csv("url_dataset.csv")
except FileNotFoundError:
    print("Error: File not found at the specified path.")
    exit()

# Use .copy() to ensure we don't mess up the original read
df_new = df.copy()

# Fix case sensitivity (just in case) and map labels
df_new['type'] = df_new['type'].astype(str).str.lower()
df_new['type'] = df_new['type'].apply(lambda x: 1 if x == 'phishing' else 0)


# 2. Define Feature Extraction Function
def extract_features(url):
    url = str(url)

    # --- Try-Except block for safety ---
    try:
        if not url.startswith(('http://', 'https://')):
            parsed_url = urlparse('http://' + url)
        else:
            parsed_url = urlparse(url)

        domain = parsed_url.netloc
    except ValueError:
        domain = url

    # Feature Logic
    dots_in_domain = domain.count('.')
    has_at_symb = 1 if '@' in url else 0
    non_alpha = len(re.findall(r'[^a-zA-Z0-9]', url))
    has_redirect_tag = 1 if "&url=" in url or "redirect=" in url or "?url=" in url else 0
    numbers_in_domain = len(re.findall(r'\d', domain))
    length = len(url)

    return [dots_in_domain, has_at_symb, non_alpha, has_redirect_tag, numbers_in_domain, length]

def predict_nn(url):
    # 1. Extract features (get the [10, 0, 5...] list)
    features = extract_features(url) 
    
    # 2. Scale them (Turn [10, 0, 5] into [0.8, -0.2, 0.5]...)
    # Reshape is needed because scaler expects a list of rows
    features_array = np.array(features).reshape(1, -1)
    scaled_features = scaler.transform(features_array)
    
    # 3. Predict
    prediction = model.predict(scaled_features)
    
    # Sigmoid returns a decimal (e.g., 0.95). We round it to get 0 or 1.
    result = "PHISHING" if prediction[0][0] > 0.5 else "SAFE"
    if result == "PHISHING":
        print("Final Verdict: PHISHING URL detected after secondary checks.")

print(predict_nn("http://malicious-site.com"))