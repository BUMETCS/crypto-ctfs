from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import sys
import json
import sqlite3
from server_config import flag

key = b'\x80\x85\xef1\x87\x0b\x18\xd9\xd0\xf0-\x9a9Y\x8b\x82' # AES-GCM Key

# Blank AAD -- decryption failure on only copying ciphertexts if AAD was not blank
def encrypt_data(data, aad=b''):
    cipher = AES.new(key, AES.MODE_GCM)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())
    return ciphertext.hex(), tag.hex(), cipher.nonce.hex()

def decrypt_data(data, aad=b''):
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(data['nonce']))
        cipher.update(aad)
        return cipher.decrypt_and_verify(bytes.fromhex(data['ciphertext']), bytes.fromhex(data['tag'])).decode()
    except Exception as e:
        return f"Decryption failed: {e} with data: {data}"

def setup_database():
    conn = sqlite3.connect('users.db')  # Connect to the database in the current folder
    cursor = conn.cursor()
    
    # Drop the existing table if it exists
    cursor.execute('DROP TABLE IF EXISTS users')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            address_encrypted BLOB,
            tag TEXT,
            nonce TEXT,
            secret BLOB,
            secret_tag TEXT,
            secret_nonce TEXT
        )
    ''')
    conn.commit()
    conn.close()

def insert_user(username, password, address, secret, aad=b''):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    encrypted_address, tag, nonce = encrypt_data(address, aad)
    encrypted_secret, secret_tag, secret_nonce = encrypt_data(secret, aad)
    cursor.execute('INSERT INTO users (username, password, address_encrypted, tag, nonce, secret, secret_tag, secret_nonce) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', 
                   (username, password, encrypted_address, tag, nonce, encrypted_secret, secret_tag, secret_nonce))
    conn.commit()
    conn.close()

def update_address(username, password, new_address, tag, nonce):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT password FROM users WHERE username = ?', (username,))
    db_password = cursor.fetchone()[0]
    if db_password != password:
        return None
    # Update the record with the new encrypted address, tag, and nonce
    cursor.execute('UPDATE users SET address_encrypted = ?, tag = ?, nonce = ? WHERE username = ?', 
                   (new_address, tag, nonce, username))
    conn.commit()
    conn.close()

def get_encrypted_address(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT address_encrypted, tag, nonce FROM users WHERE username = ?', (username,))
    result = cursor.fetchone()
    conn.close()
    return result if result else (None, None, None)

def get_decrypted_address(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT address_encrypted, tag, nonce FROM users WHERE username = ?', (username,))
    result = cursor.fetchone()

    encrypted_address, tag, nonce = result
    return decrypt_data({'ciphertext': encrypted_address, 'tag': tag, 'nonce': nonce})

def update_secret(username, new_secret, secret_tag, secret_nonce):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Update the record with the new encrypted secret, secret_tag, and secret_nonce
    cursor.execute('UPDATE users SET secret = ?, secret_tag = ?, secret_nonce = ? WHERE username = ?', 
                   (new_secret, secret_tag, secret_nonce, username))
    conn.commit()
    conn.close()

def get_encrypted_secret(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT secret, secret_tag, secret_nonce FROM users WHERE username = ?', (username,))
    result = cursor.fetchone()
    conn.close()
    return result if result else (None, None, None)

def write(data: dict):
    print(json.dumps(data))

def read():
    try:
        return json.loads(input())
    except EOFError:
        exit(0)

WELCOME="""
Welcome to the server!
Use the following methods:
- insert(username, address): Insert a new user
- update_address(username, address, tag, nonce): Update the address of a user
- update_secret(username, secret, secret_tag, secret_nonce): Update the secret of a user
- get_encrypted_address(username): Get the encrypted address of a user
- get_encrypted_secret(username): Get the encrypted secret of a user
"""

def serve():
    write({'message': WELCOME})
    setup_database()

    insert_user('user2', 'pw', "1", flag)

    while True:
        try: 
            msg = read()

            if msg['method'] == 'insert':
                if msg['aad'] is None:
                    insert_user(msg['username'], msg['password'], msg['address'], msg['secret'])
                else:
                    insert_user(msg['username'], msg['password'], msg['address'], msg['secret'], msg['aad'])
                write({'message': 'User inserted: ' + msg['username']})
            elif msg['method'] == 'update_address':
                update_address(msg['username'], msg['password'], msg['address'], msg['tag'], msg['nonce'])
                write({'message': 'Address updated: ' + msg['username']})
            elif msg['method'] == 'update_secret':
                update_secret(msg['username'], msg['secret'], msg['secret_tag'], msg['secret_nonce'])
                write({'message': 'Secret updated: ' + msg['username']})
            elif msg['method'] == 'get_encrypted_address':
                ct, tag, nonce = get_encrypted_address(msg['username'])
                write({'message': ct, 'tag': tag, 'nonce': nonce})
            elif msg['method'] == 'get_encrypted_secret':
                ct, tag, nonce = get_encrypted_secret(msg['username'])
                write({'message': ct, 'tag': tag, 'nonce': nonce})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
