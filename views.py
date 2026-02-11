import os
import re
import joblib
import numpy as np
from django.shortcuts import render
from tensorflow.keras.models import load_model
from urllib.parse import urlparse, unquote

# --- 1. SETUP: Load Model Once ---
# We use absolute paths so Django doesn't get lost
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# NOTE: Replace 'my_app' with your actual app name if different
MODEL_PATH = os.path.join(BASE_DIR, 'frontend/ml_models/phishing_nn_model.h5')
SCALER_PATH = os.path.join(BASE_DIR, 'frontend/ml_models/scaler.pkl')

print("Loading AI Models...")
try:
    model = load_model(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    print("✅ Models loaded successfully.")
except Exception as e:
    print(f"❌ Error loading models: {e}")
    model = None
    scaler = None

# --- 2. YOUR LOGIC FUNCTIONS ---

def extract_features(url):
    # Same as your script
    url = str(url)
    try:
        if not url.startswith(('http://', 'https://')):
            parsed_url = urlparse('http://' + url)
        else:
            parsed_url = urlparse(url)
        domain = parsed_url.netloc
    except ValueError:
        domain = url

    dots = domain.count('.')
    at_symbol = 1 if '@' in url else 0
    non_alpha = len(re.findall(r'[^a-zA-Z0-9]', url))
    redirect = 1 if "&url=" in url or "redirect=" in url or "?url=" in url else 0
    numbers = len(re.findall(r'\d', domain))
    length = len(url)

    return [dots, at_symbol, non_alpha, redirect, numbers, length]

def check_url_safety(url):
    """
    This is the master function that combines predict_nn and secondary_check.
    It returns a tuple: (Verdict String, Color String)
    """
    
    # --- PHASE 1: AI Prediction ---
    if not model or not scaler:
        return "Error: Model not loaded", "black"

    features = extract_features(url)
    features_array = np.array(features).reshape(1, -1)
    scaled_features = scaler.transform(features_array)
    prediction = model.predict(scaled_features)

    # If AI detects phishing immediately
    if prediction[0][0] > 0.5:
        return "PHISHING (Detected by AI)", "red"

    # --- PHASE 2: Secondary Check (If AI says Safe) ---
    
    # 2A. Domain Parsing
    try:
        if not url.startswith(('http://', 'https://')):
            domain = urlparse('http://' + url).netloc
        else:
            domain = urlparse(url).netloc
    except:
        domain = url

    # 2B. Check for Hidden Redirects (The recursive part)
    match = re.search(r'url=([^&]+)', url, re.IGNORECASE)
    if match:
        raw_link = match.group(1)
        extracted_link = unquote(raw_link)
        
        # RECURSIVE CHECK: We run the *extracted* link through the AI again!
        print(f"Redirect found! Checking hidden link: {extracted_link}")
        hidden_verdict, hidden_color = check_url_safety(extracted_link)
        
        if "PHISHING" in hidden_verdict:
            return f"PHISHING (Hidden Redirect to {extracted_link})", "red"

    # 2C. Check Non-Alpha Chars (Your strict filter)
    if re.search(r'[^a-zA-Z0-9\.\/\:\?\=\&\-\_\%\#\@]', url):
        return "PHISHING (Suspicious Characters)", "orange"

    # 2D. Check Capital Letters in Domain
    if any(char.isupper() for char in domain):
        return "PHISHING (Suspicious Capitals)", "orange"

    # If it passes ALL checks
    return "SAFE", "green"

# --- 3. THE VIEW ---

def index(request):
    result_text = None
    result_color = "black"
    input_url = ""

    if request.method == 'POST':
        input_url = request.POST.get('url_input', '')
        # Call our master function
        result_text, result_color = check_url_safety(input_url)

    return render(request, 'index.html', {
        'result': result_text,
        'color': result_color,
        'url': input_url
    })