from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json
import sqlite3

app = Flask(__name__)
key = get_random_bytes(16)  # AES-GCM Key

def encrypt_data_without_aad(data):
    cipher = AES.new(key, AES.MODE_GCM)
    cipher.update(b'')
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())
    return json.dumps({'ciphertext': ciphertext.hex(), 'tag': tag.hex(), 'nonce': cipher.nonce.hex()})

def decrypt_data_without_aad(encrypted_data):
    try:
        b = json.loads(encrypted_data)
        cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(b['nonce']))
        cipher.update(b'')
        return cipher.decrypt_and_verify(bytes.fromhex(b['ciphertext']), bytes.fromhex(b['tag'])).decode()
    except Exception as e:
        return f"Decryption failed: {e}"

def setup_database():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            address_encrypted BLOB
        )
    ''')
    conn.commit()
    conn.close()

def insert_user(username, address):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    encrypted_address = encrypt_data_without_aad(address)
    cursor.execute('INSERT INTO users (username, address_encrypted) VALUES (?, ?)', (username, encrypted_address))
    conn.commit()
    conn.close()

def update_address(username, new_encrypted_address):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET address_encrypted = ? WHERE username = ?', (new_encrypted_address, username))
    conn.commit()
    conn.close()

def get_encrypted_address(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT address_encrypted FROM users WHERE username = ?', (username,))
    result = cursor.fetchone()
    conn.close()
    return result[0] if result else None

def get_decrypted_address_without_aad(username):
    encrypted_address = get_encrypted_address(username)
    return decrypt_data_without_aad(encrypted_address) if encrypted_address else "User not found"

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
Welcome to the signing session! Line up to get your digital autograph.
Please do not disturb the signer. Only the signer can enter backstage.
"""

def serve():
    write({'message': WELCOME})

    while True:
        try: 
            msg = read()

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
