
from detector.url_features import extract_features

url = "http://example.com/login?account=verify"

features = extract_features(url)

print("\nURL:", url)
print("\nExtracted Features:")

for feature, value in features.items():
    print(f"{feature}: {value}")
