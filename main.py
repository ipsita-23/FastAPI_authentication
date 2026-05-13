from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session
import models
import auth
import re
from database import engine, SessionLocal
app=FastAPI()
models.Base.metadata.create_all(bind=engine)
def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()

class User(BaseModel):
    username: str
    password: str
    @field_validator("password")
    @classmethod
    def validate_password(cls,value):
        if len(value)<8:
            raise ValueError("Password must be at least 8 characters long")
        if not re.search(r"[A-Z]",value):
            raise ValueError("Password must be have atleast 1 uppercase letter")
        if not re.search(r"[a-z]",value):
            raise ValueError("Password must be have atleast 1 lowercase letter")
        if not re.search(r"\d",value):
            raise ValueError("Password must be have atleast 1 digit")   
        if not re.search(r"[!@#$%^&*()<>,.?/|{}]",value):
            raise ValueError("Password must be have atleast 1 special character")
        return value
                         
@app.get("/")
def home():
    return {"message": "Server running"}

@app.post("/signup")
def signup(user: User, db: Session= Depends(get_db)):
    existing_user=db.query(models.User).filter(models.User.username==user.username).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    hashed_password=auth.hash_password(user.password)
    new_user=models.User(username=user.username, password=hashed_password)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {"message":"User created successfully"}

@app.post("/login")
def login(user: User, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.username == user.username).first()
    if not db_user:
        raise HTTPException(status_code=400,detail="Invalid username")
    
    if not auth.verify_password(user.password, db_user.password):
        raise HTTPException(status_code=400, detail="Invalid password")
    return {"message": "Login successful"}