import os
from flask import Flask, render_template, request, send_file
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

app = Flask(__name__)
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# --- 1. HOME PAGE ROUTE ---
@app.route('/')
def index():
    return render_template('index.html')

# --- 2. ENCRYPTION ROUTE ---
@app.route('/encrypt', methods=['POST'])
def encrypt():
    file = request.files['file']
    if not file:
        return "No file uploaded"

    # Load Public Key
    with open("public_key.pem", "rb") as k:
        public_key = serialization.load_pem_public_key(k.read())

    # Generate AES Key and IV
    aes_key = os.urandom(32)
    iv = os.urandom(16)
    
    # Encrypt File Data
    file_data = file.read()
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(file_data) + encryptor.finalize()
    
    # Protect AES Key with RSA
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # Save Bundle
    out_path = os.path.join(UPLOAD_FOLDER, file.filename + ".locked")
    with open(out_path, "wb") as f:
        f.write(iv + encryptor.tag + encrypted_aes_key + ciphertext)
            
    return send_file(out_path, as_attachment=True)

# --- 3. DECRYPTION ROUTE (The missing piece!) ---
@app.route('/decrypt', methods=['POST'])
def decrypt():
    file = request.files['file']
    if not file:
        return "No file uploaded"

    # Load Private Key
    with open("private_key.pem", "rb") as k:
        private_key = serialization.load_pem_private_key(k.read(), password=None)

    raw_data = file.read()
    
    try:
        # Split the bundle
        iv = raw_data[:16]
        tag = raw_data[16:32]
        encrypted_aes_key = raw_data[32:288]
        ciphertext = raw_data[288:]

        # Unlock AES Key
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )

        # Decrypt Content
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        decrypted_data = decryptor.update(ciphertext) + decryptor.finalize()

        # Save and return
        out_filename = file.filename.replace(".locked", "_restored")
        out_path = os.path.join(UPLOAD_FOLDER, out_filename)
        with open(out_path, "wb") as f:
            f.write(decrypted_data)

        return send_file(out_path, as_attachment=True)
            
    except Exception as e:
        return f"Decryption Error: {str(e)}"

if __name__ == '__main__':
    app.run(debug=True)