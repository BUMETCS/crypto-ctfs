from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json
import sqlite3

key = get_random_bytes(16)  # AES-GCM Key

def encrypt_data_without_aad(data):
    cipher = AES.new(key, AES.MODE_GCM)
    cipher.update(b'')
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())
    return ciphertext.hex(), tag.hex(), cipher.nonce.hex()

def decrypt_data_without_aad(data):
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(data['nonce']))
        cipher.update(b'')
        return cipher.decrypt_and_verify(bytes.fromhex(data['ciphertext']), bytes.fromhex(data['tag'])).decode()
    except Exception as e:
        return f"Decryption failed: {e}"

def setup_database():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Drop the existing table if it exists
    cursor.execute('DROP TABLE IF EXISTS users')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            address_encrypted BLOB,
            tag TEXT,
            nonce TEXT
        )
    ''')
    conn.commit()
    conn.close()

def insert_user(username, address):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    encrypted_address, tag, nonce = encrypt_data_without_aad(address)
    cursor.execute('INSERT INTO users (username, address_encrypted, tag, nonce) VALUES (?, ?, ?, ?)', 
               (username, encrypted_address, tag, nonce))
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
    cursor.execute('SELECT address_encrypted, tag, nonce FROM users WHERE username = ?', (username,))
    result = cursor.fetchone()
    conn.close()
    return result if result else (None, None, None)

def get_decrypted_address_without_aad(username):
    encrypted_data = get_encrypted_address(username)
    if encrypted_data == (None, None, None):
        return "User not found"

    encrypted_address, tag, nonce = encrypted_data
    return decrypt_data_without_aad({'ciphertext': encrypted_address, 'tag': tag, 'nonce': nonce})

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
WIP
"""

def serve():
    write({'message': WELCOME})
    setup_database()

    while True:
        try: 
            msg = read()

            if msg['method'] == 'insert':
                insert_user(msg['username'], msg['address'])
                write({'message': 'User inserted'})
            elif msg['method'] == 'update':
                update_address(msg['username'], msg['address'])
                write({'message': 'Address updated'})
            elif msg['method'] == 'get_encrypted':
                write({'message': get_encrypted_address(msg['username'])})
            elif msg['method'] == 'get_decrypted':
                write({'message': get_decrypted_address_without_aad(msg['username'])})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
