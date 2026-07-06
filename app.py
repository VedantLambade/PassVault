import os
import re
import string
import random
import bcrypt
from flask import Flask, request, jsonify
from flask_cors import CORS
from cryptography.fernet import Fernet
from pymongo import MongoClient
from pymongo.server_api import ServerApi
import math
from flask_cors import CORS  # <-- 1. Add this import
 
 
 
 
app = Flask(__name__)
 
# Replace CORS(app) with this:
CORS(app, resources={r"/api/*": {"origins": "https://ashwin459.github.io"}}, supports_credentials=True)
 
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from pymongo import MongoClient
 
# 1. Get the Key Vault URL from your environment variables
KEY_VAULT_URL = os.environ.get("KEY_VAULT_URL")
 
# 2. Authenticate and retrieve the secret
# This assumes your App Service has 'Managed Identity' enabled
credential = DefaultAzureCredential()
client = SecretClient(vault_url=KEY_VAULT_URL, credential=credential)
 
# 'mongodb-connection-string' must match the EXACT name of the secret in your Vault
secret = client.get_secret("mongodb")
 
# 3. Now MONGO_URI is the real string, and your app works as before!
MONGO_URI = secret.value
 
if not MONGO_URI:
    raise ValueError("Critical Error: MONGO_URI environment variable is missing!")
 
# Connect to MongoDB
client = MongoClient(MONGO_URI, server_api=ServerApi('1'))
db = client["PassVault"]
passwords_collection = db["generated_passwords"]
user_account_collection = db["user_account"]
users_password_collection = db["user_passwords"]
 
# ---------------------------------------------------------
# Helper Functions for Encryption & Hashing
# ---------------------------------------------------------
def generate_key():
    return Fernet.generate_key()
 
def hash_password(password):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt)
 
def encrypt_password(key, password):
    fernet = Fernet(key)
    return fernet.encrypt(password.encode())
 
def decrypt_password(key, encrypted_password):
    fernet = Fernet(key)
    return fernet.decrypt(encrypted_password).decode()
 
def generate_strong_password():
    special_characters = "!@#$%^&*()"
    password = [
        random.choice(string.ascii_uppercase),
        random.choice(string.ascii_lowercase),
        random.choice(string.digits),
        random.choice(special_characters)
    ]
    while len(password) < 15:
        password.append(random.choice(string.ascii_letters + string.digits + special_characters))
    random.shuffle(password)
    password_str = ''.join(password)
    
    if not passwords_collection.find_one({"password": password_str}):
        passwords_collection.insert_one({"password": password_str})
        return password_str
    return generate_strong_password()
 
# ---------------------------------------------------------
# REST API Endpoints
# ---------------------------------------------------------
 
@app.route('/api/auth/register', methods=['POST'])
def create_acc():
    data = request.get_json() or {}
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    cpass = data.get('cpass')
 
    if not all([username, email, password, cpass]):
        return jsonify({"status": "error", "message": "Missing required fields."}), 400
 
    pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    if not re.match(pattern, email):
        return jsonify({"status": "error", "message": "Invalid email format."}), 400
 
    if password != cpass:
        return jsonify({"status": "error", "message": "Passwords do not match."}), 400
 
    if len(password) < 8:
        return jsonify({"status": "error", "message": "Password must be at least 8 characters long."}), 400
 
    if user_account_collection.find_one({"username": username}):
        return jsonify({"status": "error", "message": "Username already exists."}), 409
 
    hashed_password = hash_password(password)
    user_data = {
        "username": username,
        "email": email,
        "hashed_password": hashed_password,
        "key": generate_key()
    }
    user_account_collection.insert_one(user_data)
    return jsonify({"status": "success", "message": "Account created successfully!"}), 201
 
 
@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')
 
    if not username or not password:
        return jsonify({"status": "error", "message": "Missing username or password."}), 400
 
    user = user_account_collection.find_one({"username": username})
 
    if user and bcrypt.checkpw(password.encode('utf-8'), user['hashed_password']):
        # Note: In a production decoupled API, you should pass a stateless JWT token back to the frontend here.
        return jsonify({
            "status": "success", 
            "message": "Logged in successfully!",
            "user": {
                "username": user['username'],
                "email": user['email']
            }
        }), 200
    
    return jsonify({"status": "error", "message": "Invalid username or credentials."}), 401
 
 
@app.route('/api/passwords', methods=['POST'])
def add_password():
    data = request.get_json() or {}
    username = data.get('username')  # Identified via client request context
    acc_name = data.get('acc_name')
    acc_username = data.get('acc_username')
    password = data.get('acc_password')
    confirm_pass = data.get('cpass')
 
    if not all([username, acc_name, acc_username, password, confirm_pass]):
        return jsonify({"status": "error", "message": "Missing required data fields."}), 400
 
    if password != confirm_pass:
        return jsonify({"status": "error", "message": "Passwords do not match."}), 400
 
    key_doc = user_account_collection.find_one({"username": username})
    if key_doc is None:
        key = generate_key()
        user_account_collection.insert_one({"username": username, "key": key})
    else:
        key = key_doc['key']
 
    encrypted_password = encrypt_password(key, password)
    password_data = {
        "username": username,
        "acc_name": acc_name,
        "acc_username": acc_username,
        "encrypted_password": encrypted_password
    }
    users_password_collection.insert_one(password_data)
    return jsonify({"status": "success", "message": "Password saved successfully!"}), 201
 
 
@app.route('/api/passwords', methods=['GET'])
def view_pass():
    username = request.args.get('username')  # Read query string parameters
    if not username:
        return jsonify({"status": "error", "message": "Authentication context missing."}), 401
 
    stored_passwords = users_password_collection.find({"username": username})
    key_doc = user_account_collection.find_one({"username": username})
    
    if not key_doc:
        return jsonify({"status": "success", "passwords": []}), 200
 
    key = key_doc['key']
    decrypted_passwords = []
    
    for password_data in stored_passwords:
        decrypted_password = decrypt_password(key, password_data['encrypted_password'])
        decrypted_passwords.append({
            'acc_name': password_data['acc_name'],
            'acc_username': password_data['acc_username'],
            'decrypted_password': decrypted_password
        })
 
    return jsonify({"status": "success", "passwords": decrypted_passwords}), 200
 
 
@app.route('/api/passwords/generate', methods=['POST'])
def generate_password_endpoint():
    gen_password = generate_strong_password()
    return jsonify({"status": "success", "password": gen_password}), 200
 
 
@app.route('/api/passwords/check-strength', methods=['POST'])
def check_password_strength():
    data = request.get_json() or {}
    password = data.get('password', '')
 
    if not password:
        return jsonify({"status": "error", "message": "Password cannot be empty."}), 400
 
    feedback = []
    pool_size = 0
    length = len(password)
 
    # 1. Determine Pool Size & Generate Actionable Advice
    if re.search(r'[a-z]', password): 
        pool_size += 26
    else:
        feedback.append("Add lowercase letters.")
 
    if re.search(r'[A-Z]', password): 
        pool_size += 26
    else:
        feedback.append("Add uppercase letters.")
 
    if re.search(r'[0-9]', password): 
        pool_size += 10
    else:
        feedback.append("Add numbers (0-9).")
 
    if re.search(r'[^a-zA-Z0-9]', password): 
        pool_size += 32
    else:
        feedback.append("Add special symbols (e.g., @, #, $, !).")
 
    # 2. Check Length
    if length < 12:
        feedback.append(f"Increase length (currently {length} chars, recommend 12+).")
 
    if pool_size == 0:
        return jsonify({"status": "success", "strength": "Very Weak", "score": 0, "suggestions": ["Type a valid password."]})
 
    # 3. Calculate Shannon Entropy (Background Math)
    entropy = length * math.log2(pool_size)
 
    # 4. Apply Heuristic Penalties for predictable patterns
    if re.search(r'(.)\1{2,}', password): 
        entropy -= 15
        feedback.append("Remove repeating characters (e.g., 'aaa').")
    
    if re.search(r'123|234|345|456|567|678|789', password):
        entropy -= 15
        feedback.append("Remove sequential numbers (e.g., '123').")
        
    if re.search(r'qwerty|asdf|zxcv|password', password.lower()):
        entropy -= 20
        feedback.append("Avoid common keyboard patterns or dictionary words.")
 
    # 5. Map Entropy to Score
    score = 0
    if entropy >= 80: score = 5       
    elif entropy >= 60: score = 4     
    elif entropy >= 40: score = 3     
    elif entropy >= 25: score = 2     
    else: score = 1                   
 
    strengths = {5: "Uncrackable", 4: "Strong", 3: "Fair", 2: "Weak", 1: "Critical Risk", 0: "Critical Risk"}
    strength = strengths.get(score, "Critical Risk")
 
    return jsonify({
        "status": "success",
        "strength": strength,
        "score": score,
        "entropy_bits": round(entropy, 2),
        "suggestions": feedback
    }), 200
if __name__ == '__main__':
    app.run(debug=True, port=5000)