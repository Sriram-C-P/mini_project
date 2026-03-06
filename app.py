from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
import sys

# Add ml folder to path so we can import from it easily if needed, though we can just use ml.feature_extractor
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ml.feature_extractor import scan_url

app = Flask(__name__, static_folder='frontend')
CORS(app)  # Allow cross-origin requests

@app.route('/')
def index():
    return send_from_directory('frontend', 'index.html')

@app.route('/<path:path>')
def serve_static(path):
    # serve anything from the frontend directory
    if os.path.exists(os.path.join('frontend', path)):
        return send_from_directory('frontend', path)
    return "Not Found", 404

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.json
    if not data or 'url' not in data:
        return jsonify({"error": "URL is required"}), 400
    
    url = data['url']
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url
        
    result = scan_url(url)
    
    if result.get("status") == "error":
        return jsonify(result), 500
        
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
