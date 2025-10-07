from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector, hashlib, os, time, random
from twilio.rest import Client
from dotenv import load_dotenv
from secrets import token_urlsafe

# Carga variables Twilio desde .env
load_dotenv()
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
TWILIO_PHONE_NUMBER = os.getenv("TWILIO_PHONE_NUMBER")
twilio_client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)

app = Flask(__name__)
CORS(app)

db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="Mastani",
    database="react_python_db"
)
cursor = db.cursor(dictionary=True)
otp_challenges = {}

def send_sms(to_number, body):
    message = twilio_client.messages.create(
        body=body,
        from_=TWILIO_PHONE_NUMBER,
        to=to_number
    )
    print("SMS enviado SID:", message.sid)

def create_otp():
    return "{:06d}".format(random.randint(0, 999999))

@app.post("/register")
def register():
    data = request.get_json()
    name = data.get("name", "").strip()
    email = data.get("email", "").strip().lower()
    pw_hash = hashlib.sha256(data.get("password", "").encode()).hexdigest()
    phone = data.get("phone", "").strip()
    cursor.execute("SELECT id FROM users WHERE email=%s", (email,))
    if cursor.fetchone():
        return jsonify({"message": "Email ya registrado"}), 400
    cursor.execute(
        "INSERT INTO users (name, email, password, phone) VALUES (%s,%s,%s,%s)",
        (name, email, pw_hash, phone)
    )
    db.commit()
    return jsonify({"message": "Registro exitoso"})

@app.post("/login")
def login():
    data = request.get_json()
    email = data.get("email", "").strip().lower()
    pw_hash = hashlib.sha256(data.get("password", "").encode()).hexdigest()
    cursor.execute("SELECT name, phone FROM users WHERE email=%s AND password=%s", (email, pw_hash))
    user = cursor.fetchone()
    if not user:
        return jsonify({"message": "Credenciales inválidas"}), 401
    code = create_otp()
    challenge = token_urlsafe(16)
    otp_challenges[challenge] = {
        "email": email,
        "otp": code,
        "exp": int(time.time()) + 300
    }
    send_sms(user["phone"], f"Tu código OTP es: {code}")
    return jsonify({
        "message": "OTP enviado por SMS",
        "challenge": challenge,
        "user": user["name"]
    })

@app.post("/verify-otp")
def verify_otp():
    data = request.get_json()
    challenge = data.get("challenge", "")
    code = data.get("code", "").strip()
    record = otp_challenges.get(challenge)
    if not record:
        return jsonify({"message": "Desafío inválido"}), 400
    if int(time.time()) > record["exp"]:
        otp_challenges.pop(challenge, None)
        return jsonify({"message": "OTP expirado"}), 400
    print(f"OTP esperado: |{record['otp']}| --- OTP recibido: |{code}|")
    if record["otp"] != code:
        return jsonify({"message": "OTP incorrecto"}), 400
    email = record["email"]
    otp_challenges.pop(challenge, None)
    cursor.execute("SELECT name FROM users WHERE email=%s", (email,))
    user = cursor.fetchone()
    return jsonify({"message": "Login verificado", "user": user["name"]})

if __name__ == "__main__":
    app.run(port=5000, debug=True)

