from flask import Flask, jsonify, request
import sqlite3
import deputy

app = Flask(__name__)

@app.route('/users', methods=['GET', 'POST'])
def users():
    if request.method == 'GET':
        return jsonify({'users': get_all_usernames()})
    elif request.method == 'POST':
        data = request.get_json()
        if data['username'] in get_all_usernames():
            return jsonify({'error': 'Username already exists'}), 400
            
        deputy.insert_user(data['username'], data['address'], data['password'], data['secret'])
        return jsonify({'message': 'User inserted: ' + data['username']})

# Secret is the flag location
# Need one swap vertically to get other person's records
# Then one swap horizontally to enact the deputy attack on database end
@app.route('/users/<username>', methods=['GET'])
def user(username):
    if request.method == 'GET':
        data = request.get_json()
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('SELECT password FROM users WHERE username = ?', (username,))
        db_password = cursor.fetchone()[0]
        conn.close()
        if db_password != data['password']:
            return jsonify({'error': 'Password mismatch'}), 400
        return jsonify({'address': deputy.get_decrypted_address(username)})
    
# Hearbeat endpoint
@app.route('/heartbeat', methods=['GET'])
def heartbeat():
    return jsonify({'message': 'OK'})

def get_all_usernames():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT username FROM users')
    users = [row[0] for row in cursor.fetchall()]
    conn.close()
    return users

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=1338, debug=True)
