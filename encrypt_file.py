import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def encrypt_vault(file_path):
    # 1. Load the Public Key
    with open("public_key.pem", "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())

    # 2. Generate a random AES key (this is the fast key for the file)
    aes_key = os.urandom(32) # 256 bits
    iv = os.urandom(16)      # Initialization Vector for AES

    # 3. Read the file you want to lock
    with open(file_path, "rb") as f:
        file_data = f.read()

    # 4. Encrypt the file data using AES
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(file_data) + encryptor.finalize()
    tag = encryptor.tag # This "tag" ensures the file wasn't tampered with

    # 5. NOW: Encrypt the AES key using the RSA Public Key
    # This is the "Hybrid" part!
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 6. Save everything into a new "locked" file
    with open(file_path + ".locked", "wb") as f:
        # We store the IV, Tag, Encrypted Key, and the Data
        # We use fixed lengths so we know how to split them later
        for component in [iv, tag, encrypted_aes_key, ciphertext]:
            f.write(component)

    print(f"Success! {file_path} is now locked as {file_path}.locked")

if __name__ == "__main__":
    filename = input("Enter the full name of the file to encrypt (e.g., test.txt): ")
    encrypt_vault(filename)