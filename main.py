from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import create_engine, Column, Integer, String, DateTime
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta
import paramiko
import smtplib
from email.mime.text import MIMEText
import os

# ---------------- CONFIG ----------------
SECRET_KEY = "supersecretkey"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

SMTP_EMAIL = "test@mailtrap.io"
SMTP_PASSWORD = "mailtrap_password_here"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

BLOCKED_COMMANDS = ["rm -rf /", "shutdown", "reboot", ":(){"]

# ---------------- DATABASE ----------------
DATABASE_URL = "sqlite:///./app.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

# ---------------- MODELS ----------------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True)
    password = Column(String)

class Profile(Base):
    __tablename__ = "profiles"
    id = Column(Integer, primary_key=True)
    first_name = Column(String)
    last_name = Column(String)
    age = Column(Integer)
    phone = Column(String)
    email = Column(String)
    photo = Column(String)

class Server(Base):
    __tablename__ = "servers"
    id = Column(Integer, primary_key=True)
    host = Column(String)
    username = Column(String)
    password = Column(String)

class CommandLog(Base):
    __tablename__ = "command_logs"
    id = Column(Integer, primary_key=True)
    server = Column(String)
    command = Column(String)
    output = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)

Base.metadata.create_all(bind=engine)

# ---------------- SECURITY ----------------
pwd_context = CryptContext(schemes=["bcrypt"])

def hash_password(password):
    return pwd_context.hash(password)

def verify_password(password, hashed):
    return pwd_context.verify(password, hashed)

def create_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

# ---------------- EMAIL ----------------
def send_email(to, subject, body):
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = SMTP_EMAIL
    msg["To"] = to

    server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
    server.starttls()
    server.login(SMTP_EMAIL, SMTP_PASSWORD)
    server.send_message(msg)
    server.quit()

# ---------------- SSH ----------------
def execute_ssh(host, username, password, command):
    for blocked in BLOCKED_COMMANDS:
        if blocked in command:
            return {"error": "Command not allowed"}

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username=username, password=password)

    stdin, stdout, stderr = client.exec_command(command)
    output = stdout.read().decode()
    error = stderr.read().decode()
    client.close()

    return {
        "output": output,
        "error": error
    }

# ---------------- APP ----------------
app = FastAPI(title="Remote Server Manager API")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------------- AUTH ----------------
@app.post("/register")
def register(email: str, password: str, db: Session = Depends(get_db)):
    user = User(email=email, password=hash_password(password))
    db.add(user)
    db.commit()
    return {"message": "User registered"}

@app.post("/login")
def login(email: str, password: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(password, user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token({"sub": email})
    return {"token": token}

# ---------------- PROFILE ----------------
@app.post("/profile")
def create_profile(data: dict, db: Session = Depends(get_db)):
    profile = Profile(**data)
    db.add(profile)
    db.commit()
    return {"message": "Profile created"}

@app.get("/profile/{email}")
def get_profile(email: str, db: Session = Depends(get_db)):
    return db.query(Profile).filter(Profile.email == email).first()

@app.put("/profile/{email}")
def update_profile(email: str, data: dict, db: Session = Depends(get_db)):
    db.query(Profile).filter(Profile.email == email).update(data)
    db.commit()
    return {"message": "Profile updated"}

@app.delete("/profile/{email}")
def delete_profile(email: str, db: Session = Depends(get_db)):
    db.query(Profile).filter(Profile.email == email).delete()
    db.commit()
    return {"message": "Profile deleted"}

# ---------------- SERVER ----------------
@app.post("/server")
def add_server(data: dict, db: Session = Depends(get_db)):
    server = Server(**data)
    db.add(server)
    db.commit()
    return {"message": "Server added"}

@app.get("/server")
def list_servers(db: Session = Depends(get_db)):
    return db.query(Server).all()

# ---------------- EXECUTE COMMAND ----------------
@app.post("/execute")
def execute(server_id: int, command: str, db: Session = Depends(get_db)):
    server = db.query(Server).get(server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")

    result = execute_ssh(server.host, server.username, server.password, command)

    log = CommandLog(
        server=server.host,
        command=command,
        output=str(result)
    )
    db.add(log)
    db.commit()

    send_email(
        SMTP_EMAIL,
        "SSH Command Executed",
        f"Server: {server.host}\nCommand: {command}\nResult: {result}"
    )

    return result
