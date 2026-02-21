print("Python is starting...")
import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def create_keys():
    print("Generating RSA keys... please wait.")
    
    # 1. Generate the Private Key
    # 2048-bit is the industry standard for security
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # 2. Save the Private Key to a file (private_key.pem)
    # This is like your physical house key - keep it safe!
    with open("private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # 3. Extract and save the Public Key (public_key.pem)
    # This is the "lock" you can give to anyone
    public_key = private_key.public_key()
    with open("public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print("Success! 'private_key.pem' and 'public_key.pem' have been created.")

if __name__ == "__main__":
    create_keys()