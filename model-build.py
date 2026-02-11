import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import pickle
import re

#1. Feature extraction
def extract_features(url):
    url = str(url)
    length = len(url)

    non_char_count = len(re.findall(r'[^a-zA-Z0-9]',url))

    dots = url.count('.')
    slashes = url.count('/')
    at_sym = url.count('@')
    hyphen = url.count('-')

    has_ip = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',url) else 0

    return [length,non_char_count,dots,slashes,at_sym,hyphen,has_ip]



def predict_url(new_url):

    with open('Accuracy-82-RandomForest.pkl','rb') as file:
        model = pickle.load(file)

    features = extract_features(new_url)
    features_array = np.array(features).reshape(1,-1)

    predictions = model.predict(features_array)[0]

    if predictions == 1:
        return "Phishing Detected"
    else:
        return "Legitimate"
    
print(predict_url("http://0xD8.0x3A.0xD6.0xE7"))