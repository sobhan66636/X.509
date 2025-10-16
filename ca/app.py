from flask import Flask, request, jsonify
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime, os

app = Flask(__name__)
DATA_DIR = 'data'
KEY_FILE = os.path.join(DATA_DIR, 'ca_key.pem')
CERT_FILE = os.path.join(DATA_DIR, 'ca_cert.pem')
revoked_serials = set()

def load_or_generate_ca():
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(KEY_FILE) and os.path.exists(CERT_FILE):
        with open(KEY_FILE, 'rb') as kf, open(CERT_FILE, 'rb') as cf:
            key = serialization.load_pem_private_key(kf.read(), None)
            cert = x509.load_pem_x509_certificate(cf.read())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "My Root CA"),
        ])
        cert = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
        cert = cert.public_key(key.public_key()).serial_number(x509.random_serial_number())
        cert = cert.not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
        cert = cert.not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
        cert = cert.add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        cert = cert.sign(key, hashes.SHA256())
        with open(KEY_FILE, 'wb') as kf:
            kf.write(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        with open(CERT_FILE, 'wb') as cf:
            cf.write(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert

ca_key, ca_cert = load_or_generate_ca()

@app.route('/issue_cert', methods=['POST'])
def issue_cert():
    data = request.get_json()
    csr = x509.load_pem_x509_csr(data['csr'].encode())
    cert = x509.CertificateBuilder().subject_name(csr.subject)
    cert = cert.issuer_name(ca_cert.subject).public_key(csr.public_key())
    cert = cert.serial_number(x509.random_serial_number())
    cert = cert.not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(minutes=1))
    cert = cert.not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    cert = cert.sign(ca_key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return jsonify({'cert': pem.decode()})

@app.route('/revoke', methods=['POST'])
def revoke():
    serial = int(request.get_json()['serial'])
    revoked_serials.add(serial)
    return jsonify({'status': 'revoked', 'serial': serial})

@app.route('/crl', methods=['GET'])
def crl():
    builder = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
    builder = builder.last_update(datetime.datetime.utcnow())
    builder = builder.next_update(datetime.datetime.utcnow() + datetime.timedelta(days=1))
    for s in revoked_serials:
        revoked = x509.RevokedCertificateBuilder().serial_number(s)
        revoked = revoked.revocation_date(datetime.datetime.utcnow()).build()
        builder = builder.add_revoked_certificate(revoked)
    crl = builder.sign(ca_key, hashes.SHA256())
    return jsonify({'crl': crl.public_bytes(serialization.Encoding.PEM).decode()})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
