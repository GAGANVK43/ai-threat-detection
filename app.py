from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

def detect_phishing(url):
    suspicious_keywords = ["login", "verify", "bank", "secure", "update"]
    if "https" not in url:
        return True
    for word in suspicious_keywords:
        if word in url.lower():
            return True
    if len(url) > 50:
        return True
    return False

def detect_malware(file_size, process_count):
    if file_size > 500 or process_count > 50:
        return True
    return False

@app.route('/')
def home():
    return render_template('dashboard.html')

@app.route('/api/check', methods=['POST'])
def check():
    data = request.get_json()

    url = data.get("url", "")
    file_size = float(data.get("file_size", 0))
    process_count = int(data.get("process_count", 0))

    phishing = detect_phishing(url)
    malware = detect_malware(file_size, process_count)

    if phishing:
        result = "⚠️ Phishing Attack Detected"
    elif malware:
        result = "⚠️ Malware Detected"
    else:
        result = "✅ Safe Activity"

    return jsonify({"result": result})

if __name__ == "__main__":
    app.run(debug=True)
