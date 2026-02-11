from tensorflow.keras.models import load_model
import joblib
import numpy as np
import pandas as pd
import re
from urllib.parse import urlparse, unquote


# Load everything back
final_result=""

#model and scaler
model = load_model('phishing_nn_model.h5')
scaler = joblib.load('scaler.pkl')


#Feature Extraction Function
def extract_features(url):
    url = str(url)

    try:
        if not url.startswith(('http://', 'https://')):
            parsed_url = urlparse('http://' + url)
        else:
            parsed_url = urlparse(url)

        domain = parsed_url.netloc
    except ValueError:
        domain = url

    dots_in_domain = domain.count('.')
    has_at_symb = 1 if '@' in url else 0
    non_alpha = len(re.findall(r'[^a-zA-Z0-9]', url))
    has_redirect_tag = 1 if "&url=" in url or "redirect=" in url or "?url=" in url else 0
    numbers_in_domain = len(re.findall(r'\d', domain))
    length = len(url)

    return [dots_in_domain, has_at_symb, non_alpha, has_redirect_tag, numbers_in_domain, length]

def predict_nn(url):
    features = extract_features(url) 
    
    features_array = np.array(features).reshape(1, -1)
    scaled_features = scaler.transform(features_array)
    
    prediction = model.predict(scaled_features)
    
    result = "PHISHING" if prediction[0][0] > 0.5 else "SAFE"
    if result == "PHISHING":
        print("PHISHING URL detected.")
    else:
        secondary_check(url)

def secondary_check(url):
    final_result = False
    url = str(url)

    # Checking credibility of the domain
    try:
        if not url.startswith(('http://', 'https://')):
            domain = urlparse('http://' + url).netloc
        else:
            domain = urlparse(url).netloc
    except ValueError:
        domain = url

    # --- CHECK 1: Regex Extraction for "url=" Tag --    
    match = re.search(r'url=([^&]+)', url, re.IGNORECASE)
    
    if match:
        raw_link = match.group(1)
        
        # Clean it up (decode %2F, %3A, etc.)
        extracted_link = unquote(raw_link)
        predict_nn(extracted_link)

    # --- CHECK 2: Non-Alphabetic Characters ---
    non_alpha_chars = re.findall(r'[^a-zA-Z0-9\.\/\:\?\=\&\-\_\%\#\@]', url)

    if non_alpha_chars:
        final_result = True

    # --- CHECK 3: Capital Letters in Domain ---
    capital_letters = [char for char in domain if char.isupper()]
    
    if capital_letters:
        final_result = True

    if final_result==True:
        print("PHISHING URL detected")

#print(predict_nn("https://www.microsoft.com@bad-hacker-site.net/login"))
#print(predict_nn("https://www.pаypal.com"))
#print(predict_nn("https://www.googIe.com"))
a = input("Enter url : ")
print(predict_nn(a))
#print(predict_nn("http://0xD8.0x3A.0xD6.0xE7"))