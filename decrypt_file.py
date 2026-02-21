import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def decrypt_vault(file_path):
    # 1. Load your Private Key (The secret one!)
    with open("private_key.pem", "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None # We didn't set a password for the key file earlier
        )

    # 2. Open the locked file and read the raw bytes
    with open(file_path, "rb") as f:
        iv = f.read(16)               # First 16 bytes are the IV
        tag = f.read(16)              # Next 16 bytes are the Tag
        encrypted_aes_key = f.read(256) # Next 256 bytes are the RSA-encrypted Key
        ciphertext = f.read()         # The rest is the actual encrypted file data

    # 3. Use RSA Private Key to unlock the AES Key
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 4. Use the unlocked AES key to decrypt the file data
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv, tag))
    decryptor = cipher.decryptor()
    
    try:
        decrypted_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # 5. Save the restored data (removing the .locked extension)
        output_filename = file_path.replace(".locked", "_restored")
        with open(output_filename, "wb") as f:
            f.write(decrypted_data)
        print(f"Success! File restored as: {output_filename}")
        
    except Exception as e:
        print("Decryption failed! The file might have been tampered with or the key is wrong.")

if __name__ == "__main__":
    filename = input("Enter the name of the .locked file (e.g., test.txt.locked): ")
    decrypt_vault(filename)