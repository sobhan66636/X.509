import requests, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DATA_DIR = 'data'
os.makedirs(DATA_DIR, exist_ok=True)

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
csr = x509.CertificateSigningRequestBuilder().subject_name(
    x509.Name([
        x509.NameAttribute(x509.oid.NameOID.COUNTRY_NAME, "IR"),
        x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "client.local"),
    ])
).sign(key, hashes.SHA256())
csr_pem = csr.public_bytes(serialization.Encoding.PEM)
with open(os.path.join(DATA_DIR, 'client.csr.pem'), 'wb') as f:
    f.write(csr_pem)
with open(os.path.join(DATA_DIR, 'client.key.pem'), 'wb') as f:
    f.write(key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))

resp = requests.post('http://ra:5000/request_cert', json={'csr': csr_pem.decode()}).json()
cert_pem = resp['cert'].encode()
with open(os.path.join(DATA_DIR, 'client.cert.crt'), 'wb') as f:
    f.write(cert_pem)
print("Certificate saved as client.cert.pem and ready for HTTPS deployment.")
