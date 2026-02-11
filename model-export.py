import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import pickle
import re
import pandas as pd


# 1. Load your dataset
# Replace with your actual path from the previous step
df = pd.read_csv('/home/master/Documents/majorProject/url_dataset.csv')
df_new = df
df_new['type'] = df_new['type'].apply(lambda x: 1 if x == 'phishing' else 0)
df_new['type'].value_counts()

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



X = np.array([extract_features(u) for u in df_new['url']])
y  =df_new['type'].values

X_train,X_test,y_train,y_test = train_test_split(X,y,test_size=0.2,random_state=42)

model = RandomForestClassifier(n_estimators=100,random_state=42)
model.fit(X_train,y_train)

with open('Accuracy-82-RandomForest.pkl','wb') as file:
    pickle.dump(model,file)
    
