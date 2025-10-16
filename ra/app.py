from flask import Flask, request, jsonify
import requests, os, json
from datetime import datetime

app = Flask(__name__)
RA_LOG = 'logs/ra.log'
CRL_FILE = 'logs/ca_crl.pem'
CA_URL = 'http://ca:5000'
STUDENT = {'name': 'StudentName', 'id': 'StudentID'}

os.makedirs(os.path.dirname(RA_LOG), exist_ok=True)

@app.route('/request_cert', methods=['POST'])
def request_cert():
    data = request.get_json()
    entry = {
        'timestamp': datetime.utcnow().isoformat(),
        'student': STUDENT,
        'csr': data['csr']
    }
    with open(RA_LOG, 'a') as f:
        f.write(json.dumps(entry) + '\n')
    resp = requests.post(f"{CA_URL}/issue_cert", json={'csr': data['csr']})
    return jsonify(resp.json())

@app.route('/save_crl', methods=['GET'])
def save_crl():
    resp = requests.get(f"{CA_URL}/crl")
    if resp.status_code != 200:
        return jsonify({'status': 'error', 'message': 'Failed to fetch CRL', 'detail': resp.text})
    crl_pem = resp.json().get("crl")
    with open(CRL_FILE, "w") as f:
        f.write(crl_pem)
    return jsonify({'status': 'success', 'path': CRL_FILE})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
