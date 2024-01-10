from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json
import sqlite3
from server_config import flag

key = get_random_bytes(16)  # AES-GCM Key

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
            nonce TEXT,
            aad BLOB
        )
    ''')
    conn.commit()
    conn.close()

def insert_user(username, address, aad=b''):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    encrypted_address, tag, nonce = encrypt_data(address, aad)
    cursor.execute('INSERT INTO users (username, address_encrypted, tag, nonce, aad) VALUES (?, ?, ?, ?, ?)', 
               (username, encrypted_address, tag, nonce, aad))
    conn.commit()
    conn.close()

def update_address(username, new_encrypted_address, tag, nonce):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Update the record with the new encrypted address, tag, and nonce
    cursor.execute('UPDATE users SET address_encrypted = ?, tag = ?, nonce = ? WHERE username = ?', 
                   (new_encrypted_address, tag, nonce, username))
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

    insert_user('user2', flag)

    while True:
        try: 
            msg = read()

            if msg['method'] == 'insert':
                if msg['aad'] is None:
                    insert_user(msg['username'], msg['address'])
                else:
                    insert_user(msg['username'], msg['address'], msg['aad'])
                write({'message': 'User inserted: ' + msg['username']})
            elif msg['method'] == 'update':
                update_address(msg['username'], msg['address'], msg['tag'], msg['nonce'])
                write({'message': 'Address updated: ' + msg['username']})
            elif msg['method'] == 'get_encrypted':
                ct, tag, nonce = get_encrypted_address(msg['username'])
                write({'message': ct, 'tag': tag, 'nonce': nonce})
            elif msg['method'] == 'get_decrypted':
                write({'message': get_decrypted_address(msg['username'])})
            else:
                write({'error': 'Invalid method'})

        except Exception as e:
            write({'error': repr(e)})

if __name__ == "__main__": 
    serve()
