from flask import Flask, request, jsonify
import requests, os
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import datetime


app = Flask(__name__)
CA_URL = 'http://ca:5000'
CA_CERT_FILE = 'ca_data/ca_cert.pem'

with open(CA_CERT_FILE, 'rb') as f:
    ca_cert = x509.load_pem_x509_certificate(f.read())

@app.route('/validate', methods=['POST'])
def validate():
    cert_pem = request.get_json()['cert']
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        now = datetime.datetime.utcnow()

        result = {
            'subject': cert.subject.rfc4514_string(),
            'issuer': cert.issuer.rfc4514_string(),
            'serial_number': str(cert.serial_number),
            'not_valid_before': cert.not_valid_before.isoformat(),
            'not_valid_after': cert.not_valid_after.isoformat(),
            'signature_algorithm': cert.signature_hash_algorithm.name
        }

        # Always check validity time
        if now < cert.not_valid_before or now > cert.not_valid_after:
            result['valid'] = False
            result['reason'] = 'expired'
            return jsonify(result)

        # Check issuer identity
        if cert.issuer == ca_cert.subject:
            result['signed_by'] = 'our_ca'

            # Verify signature
            try:
                ca_cert.public_key().verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    cert.signature_hash_algorithm,
                )
            except InvalidSignature:
                result['valid'] = False
                result['reason'] = 'invalid signature'
                return jsonify(result)

            # Check CRL
            crl_resp = requests.get(f"{CA_URL}/crl").json()
            crl = x509.load_pem_x509_crl(crl_resp['crl'].encode())
            for revoked in crl:
                if revoked.serial_number == cert.serial_number:
                    result['valid'] = False
                    result['reason'] = 'revoked'
                    result['revoked_at'] = revoked.revocation_date.isoformat()
                    return jsonify(result)

            # All checks passed
            result['valid'] = True
            return jsonify(result)

        else:
            # Not our CA — just time is checked
            result['signed_by'] = 'external_ca'
            result['valid'] = True
            result['note'] = 'issuer not our CA, only validity time was checked'
            return jsonify(result)

    except Exception as e:
        return jsonify({'valid': False, 'reason': f'parse error: {str(e)}'})




if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)



