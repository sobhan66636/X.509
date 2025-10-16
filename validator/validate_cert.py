import os
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import json

CRT_FILE = "data/www.mozilla.org.crt"  # expected certificate chain file
VA_URL = "http://va:5000/validate"

DATA_DIR = "data"
os.makedirs(DATA_DIR, exist_ok=True)

# 1. Generate private key
print("[1] Generating private key...")
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
key_file = os.path.join(DATA_DIR, "demo.key.pem")
with open(key_file, "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption()))
print("  ➤ Saved to", key_file)

# 2. Generate CSR
print("[2] Generating CSR...")
csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
    x509.NameAttribute(x509.oid.NameOID.COUNTRY_NAME, "IR"),
    x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "demo.local"),
])).sign(key, hashes.SHA256())
csr_file = os.path.join(DATA_DIR, "demo.csr.pem")
with open(csr_file, "wb") as f:
    f.write(csr.public_bytes(serialization.Encoding.PEM))
print("  ➤ Saved to", csr_file)

# 3. Send CSR to RA to get certificate
print("[3] Sending CSR to RA...")
ra_url = "http://ra:5000/request_cert"
resp = requests.post(ra_url, json={"csr": csr.public_bytes(serialization.Encoding.PEM).decode()})
cert_pem = resp.json()["cert"]
cert_file = os.path.join(DATA_DIR, "demo.cert.pem")
with open(cert_file, "w") as f:
    f.write(cert_pem)
print("  ➤ Certificate received and saved to", cert_file)

# 4. Validate cert via VA
print("[4] Validating certificate via VA...")
va_url = "http://va:5000/validate"
resp = requests.post(va_url, json={"cert": cert_pem})
result = resp.json()
result_file = os.path.join(DATA_DIR, "demo.validate.json")
with open(result_file, "w") as f:
    json.dump(result, f, indent=2)
print("  ➤ Validation result saved to", result_file)
print("  ➤ Result:", result)

# 5. Revoke certificate
print("[5] Sending revoke request to CA...")
cert = x509.load_pem_x509_certificate(cert_pem.encode())
serial = cert.serial_number
revoke_url = "http://ca:5000/revoke"
resp = requests.post(revoke_url, json={"serial": str(serial)})
print("  ➤ Revoke response:", resp.json())

# 6. Validate again after revocation
print("[6] Validating again after revocation...")
resp = requests.post(va_url, json={"cert": cert_pem})
result2 = resp.json()
result_file2 = os.path.join(DATA_DIR, "demo.validate_after_revoke.json")
with open(result_file2, "w") as f:
    json.dump(result2, f, indent=2)
print("  ➤ New validation result saved to", result_file2)
print("  ➤ Result after revoke:", result2)

# 7. Validate site with "M" first
if not os.path.exists(CRT_FILE):
    print(f"Error: {CRT_FILE} not found.")
    exit(1)

with open(CRT_FILE, "r") as f:
    chain_pem = f.read()

response = requests.post(VA_URL, json={"cert": chain_pem})
result = response.json()
RESULT_FILE = "data/validation_result.json"
with open(RESULT_FILE, "w") as f:
    json.dump(result, f, indent=2)

print("Validation complete.")
print(f"Result saved to {RESULT_FILE}")
