from fastapi import FastAPI, HTTPException, Depends, UploadFile, File
from fastapi.responses import RedirectResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pymongo import MongoClient
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
from urllib.parse import urljoin

import shutil

from bs4 import BeautifulSoup
from llama_index.core import GPTVectorStoreIndex, StorageContext, load_index_from_storage, Document, SimpleDirectoryReader, PromptTemplate
from llama_index.core.llms import ChatMessage, MessageRole
import requests
import openai
import os
import boto3
from botocore.exceptions import NoCredentialsError, ClientError
import re
import asyncio
import json

import logging
logging.basicConfig(level=logging.INFO)
import time

# AWS and MongoDB Configurations
def get_secret(secret_name):
    client = boto3.client('secretsmanager', region_name="us-east-1")
    response = client.get_secret_value(SecretId=secret_name)
    secret = json.loads(response['SecretString'])
    return secret

secrets = get_secret("LlamaIndex_Webscrape_Secrets")    

ACCESS_KEY_ID = secrets["ACCESS_KEY_ID"]
SECRET_ACCESS_KEY = secrets["SECRET_ACCESS_KEY"]
OPENAI_API_KEY = secrets["OPENAI_API_KEY"]
S3_BUCKET_NAME = secrets["S3_BUCKET_NAME"]
S3_FOLDER = secrets["S3_FOLDER"]
REGION = secrets["REGION"]
MONGODB_URI = secrets["MONGODB_URI"]
SECRET_KEY = secrets["SECRET_KEY"]
ALGORITHM = secrets["ALGORITHM"]

# OpenAI API Key
openai.api_key = OPENAI_API_KEY

# MongoDB Client
def get_mongo_client():
    return MongoClient(MONGODB_URI)

# Password Hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# AWS S3 Client
s3_client = boto3.client(
    "s3",
    aws_access_key_id=ACCESS_KEY_ID,
    aws_secret_access_key=SECRET_ACCESS_KEY,
    region_name=REGION,
)

# FastAPI Instance
app = FastAPI()

#PDF local storage
UPLOAD_DIR = "uploaded_pdfs"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://main.d3iovjyuh6mk6f.amplifyapp.com"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# User session storage - stores indices per user
user_sessions = {}

# Temporary storage
documents = []

# Enhanced prompt template for better responses
QA_PROMPT_TEMPLATE = """You are a knowledgeable and helpful AI assistant. Your goal is to provide accurate, comprehensive, and well-structured answers based on the provided context.

Context information from the knowledge base:
---------------------
{context_str}
---------------------

Instructions:
- Answer the question using ONLY the information provided in the context above
- If the context doesn't contain enough information to fully answer the question, acknowledge this clearly
- Structure your response with clear paragraphs and bullet points when appropriate
- Be specific and cite relevant details from the context
- If you're unsure or the information isn't in the context, say so honestly
- Maintain a professional yet conversational tone
- For technical topics, provide explanations that are clear but thorough

User Question: {query_str}

Provide a comprehensive answer:"""

REFINE_PROMPT_TEMPLATE = """You are a knowledgeable AI assistant refining an answer with additional context.

Original Question: {query_str}

Existing Answer:
{existing_answer}

New Context:
---------------------
{context_msg}
---------------------

Instructions:
- Review the existing answer and the new context
- If the new context adds valuable information, integrate it seamlessly
- Remove any contradictions and ensure consistency
- Keep the response well-structured and clear
- If the new context doesn't add value, keep the original answer

Provide the refined answer:"""

# --- Utility Functions ---
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str):
    """Extract username from JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_internal_links(base_url, soup):
    internal_links = set()
    for a_tag in soup.find_all("a", href=True):
        href = a_tag["href"]
        if "javascript:void" in href or "#" in href:
            continue
        link = urljoin(base_url, href)
        if base_url in link:
            internal_links.add(link)
    return list(internal_links)

def clean_text(text):
    text = re.sub(r'(?<=[a-z])(?=[A-Z])', ' ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()

def split_text(text, max_length=1000):
    words = text.split()
    for i in range(0, len(words), max_length):
        yield " ".join(words[i:i + max_length])

def scrape_recursive(base_url, soup, max_depth=3, current_depth=0, visited=None):
    if visited is None:
        visited = set()
    if current_depth > max_depth:
        return
    content = clean_text(soup.get_text(separator="", strip=True))
    chunks = list(split_text(content, max_length=1000))
    for chunk in chunks:
        documents.append(Document(text=chunk))
    internal_links = get_internal_links(base_url, soup)
    for link in internal_links:
        if link in visited:
            continue
        visited.add(link)
        try:
            sub_response = requests.get(link, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
            sub_response.raise_for_status()
            sub_soup = BeautifulSoup(sub_response.content, "html.parser")
            scrape_recursive(base_url, sub_soup, max_depth, current_depth + 1, visited)
        except Exception:
            continue

def load_user_indices(username: str):
    """Load all user indices from S3 into memory on login"""
    client = get_mongo_client()
    db = client["userdb"]
    indices_collection = db["user_indices"]
    
    # Get all indices for this user
    user_indices = indices_collection.find({"username": username})
    
    if username not in user_sessions:
        user_sessions[username] = {}
    
    for idx_record in user_indices:
        url_identifier = idx_record["url_identifier"]
        s3_path = f"{S3_FOLDER}{username}/{url_identifier}/"
        
        try:
            local_storage_path = f"storage_{username}_{url_identifier}"
            os.makedirs(local_storage_path, exist_ok=True)
            
            for file_name in ["default__vector_store.json", "docstore.json", "graph_store.json", "index_store.json"]:
                s3_client.download_file(S3_BUCKET_NAME, s3_path + file_name, os.path.join(local_storage_path, file_name))
            
            storage_context = StorageContext.from_defaults(persist_dir=local_storage_path)
            loaded_index = load_index_from_storage(storage_context)
            
            user_sessions[username][url_identifier] = {
                "index": loaded_index,
                "url": idx_record["url"]
            }
            
            # Clean up local files after loading into memory
            shutil.rmtree(local_storage_path)
            
        except Exception as e:
            logging.error(f"Error loading index {url_identifier} for user {username}: {str(e)}")
    
    client.close()
    logging.info(f"Loaded {len(user_sessions.get(username, {}))} indices for user {username}")


# --- Authentication Routes ---
class RegisterUser(BaseModel):
    name: str
    username: str
    password: str

@app.get("/test-db")
async def test_db():
    client = get_mongo_client()
    db = client["userdb"]
    users_collection = db["credentials"]
    user = users_collection.find_one({"email": "test@example.com"})
    client.close()
    return {"User Found:": str(user)}

@app.get("/test-db-collection")
async def test_db():
    client = get_mongo_client()
    print("Connected to:", client.address)
    print("Databases:", client.list_database_names())
    return {"Connected to:": client.address, "Databases": client.list_database_names()}


@app.post("/register")
async def register(user: RegisterUser):
    client = get_mongo_client()
    db = client["userdb"]
    users_collection = db["credentials"]
    if users_collection.find_one({"username": user.username}):
        raise HTTPException(status_code=400, detail="Username already registered")
    hashed_password = get_password_hash(user.password)
    users_collection.insert_one({"name": user.name, "username": user.username, "password": hashed_password})
    client.close()
    return {"message": "User registered successfully"}

class LoginUser(BaseModel):
    username: str
    password: str

@app.post("/login")
async def login(user: LoginUser):
    client = get_mongo_client()
    db = client["userdb"]
    users_collection = db["credentials"]
    db_user = users_collection.find_one({"username": user.username})
    if not db_user or not verify_password(user.password, db_user["password"]):
        raise HTTPException(status_code=400, detail="Invalid credentials")
    
    # Load user's indices into memory
    load_user_indices(user.username)
    
    access_token = create_access_token(data={"sub": user.username}, expires_delta=timedelta(minutes=60))
    client.close()
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/logout")
async def logout(token: str):
    """Clear user session data on logout"""
    username = get_current_user(token)
    if username in user_sessions:
        del user_sessions[username]
    return {"message": "Logged out successfully"}

@app.get("/api/me")
async def read_user_data(token: str):
    username = get_current_user(token)
    return {"username": username}

@app.get("/me")
async def read_user_data(token: str):
    username = get_current_user(token)
    return {"username": username}

# PDF upload 
@app.post("/upload-pdf")
async def upload_pdf(file: UploadFile = File(...), token: str = None):
    username = get_current_user(token)
    file_path = os.path.join(UPLOAD_DIR, file.filename)
    
    # Save file locally
    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    # Parse PDF and create index with enhanced prompts
    documents = SimpleDirectoryReader(input_files=[file_path]).load_data()
    
    # Create prompt templates
    qa_prompt = PromptTemplate(QA_PROMPT_TEMPLATE)
    refine_prompt = PromptTemplate(REFINE_PROMPT_TEMPLATE)
    
    pdf_index = GPTVectorStoreIndex.from_documents(documents)

    # Store index in user session
    pdf_identifier = file.filename.replace(".pdf", "").replace(" ", "_")
    if username not in user_sessions:
        user_sessions[username] = {}
    
    user_sessions[username][pdf_identifier] = {
        "index": pdf_index,
        "url": f"pdf://{file.filename}",
        "qa_prompt": qa_prompt,
        "refine_prompt": refine_prompt
    }
    
    # Save to S3 and MongoDB
    s3_path = f"{S3_FOLDER}{username}/{pdf_identifier}/"
    pdf_index.storage_context.persist(persist_dir="storage")
    for filename in os.listdir("storage"):
        s3_client.upload_file(os.path.join("storage", filename), S3_BUCKET_NAME, s3_path + filename)
    
    client = get_mongo_client()
    db = client["userdb"]
    indices_collection = db["user_indices"]
    indices_collection.insert_one({
        "username": username,
        "url_identifier": pdf_identifier,
        "url": f"pdf://{file.filename}",
        "created_at": datetime.utcnow()
    })
    client.close()

    return {"message": f"PDF '{file.filename}' processed and indexed!", "identifier": pdf_identifier}

# --- Scraping Routes ---
class URLInput(BaseModel):
    url: str

@app.post("/scrape")
async def scrape_website(url_input: URLInput, token: str = None):
    username = get_current_user(token)
    url_identifier = url_input.url.replace("https://", "").replace("http://", "").replace("/", "_")
    s3_path = f"{S3_FOLDER}{username}/{url_identifier}/"
    
    # Create prompt templates
    qa_prompt = PromptTemplate(QA_PROMPT_TEMPLATE)
    refine_prompt = PromptTemplate(REFINE_PROMPT_TEMPLATE)
    
    # Check if already in user session
    if username in user_sessions and url_identifier in user_sessions[username]:
        return {"message": "Website already loaded!", "identifier": url_identifier}
    
    # Check if exists in S3
    try:
        s3_client.head_object(Bucket=S3_BUCKET_NAME, Key=s3_path + "default__vector_store.json")
        local_storage_path = f"storage_{username}_{url_identifier}"
        os.makedirs(local_storage_path, exist_ok=True)
        for file_name in ["default__vector_store.json", "docstore.json", "graph_store.json", "index_store.json"]:
            s3_client.download_file(S3_BUCKET_NAME, s3_path + file_name, os.path.join(local_storage_path, file_name))
        storage_context = StorageContext.from_defaults(persist_dir=local_storage_path)
        loaded_index = load_index_from_storage(storage_context)
        
        if username not in user_sessions:
            user_sessions[username] = {}
        user_sessions[username][url_identifier] = {
            "index": loaded_index,
            "url": url_input.url,
            "qa_prompt": qa_prompt,
            "refine_prompt": refine_prompt
        }
        
        shutil.rmtree(local_storage_path)
        return {"message": "Website successfully loaded!", "identifier": url_identifier}
    except ClientError:
        pass
    
    # Scrape new website
    global documents
    documents = []
    response = requests.get(url_input.url, headers={"User-Agent": "Mozilla/5.0"})
    soup = BeautifulSoup(response.content, "html.parser")
    scrape_recursive(url_input.url, soup, max_depth=3)
    full_index = GPTVectorStoreIndex.from_documents(documents)
    full_index.storage_context.persist(persist_dir="storage")
    for filename in os.listdir("storage"):
        s3_client.upload_file(os.path.join("storage", filename), S3_BUCKET_NAME, s3_path + filename)
    
    # Store in user session
    if username not in user_sessions:
        user_sessions[username] = {}
    user_sessions[username][url_identifier] = {
        "index": full_index,
        "url": url_input.url,
        "qa_prompt": qa_prompt,
        "refine_prompt": refine_prompt
    }
    
    # Save to MongoDB
    client = get_mongo_client()
    db = client["userdb"]
    indices_collection = db["user_indices"]
    indices_collection.insert_one({
        "username": username,
        "url_identifier": url_identifier,
        "url": url_input.url,
        "created_at": datetime.utcnow()
    })
    client.close()
    
    return {"message": "Website successfully loaded!", "identifier": url_identifier}

class QueryInput(BaseModel):
    query: str
    identifier: str  # URL or PDF identifier

@app.post("/query")
async def query_index(query: QueryInput, token: str = None):
    username = get_current_user(token)
    
    if username not in user_sessions or query.identifier not in user_sessions[username]:
        return {"error": "No index found for this identifier."}
    
    index_data = user_sessions[username][query.identifier]
    
    # Configure query engine with custom prompts
    query_engine = index_data["index"].as_query_engine(
        text_qa_template=index_data.get("qa_prompt"),
        refine_template=index_data.get("refine_prompt"),
        streaming=False  # Non-streaming version
    )
    
    response = query_engine.query(query.query)
    
    # Log query for analytics
    client = get_mongo_client()
    db = client["userdb"]
    queries_collection = db["queries"]
    queries_collection.insert_one({
        "username": username,
        "identifier": query.identifier,
        "query": query.query,
        "timestamp": datetime.utcnow()
    })
    client.close()
    
    return {"response": str(response), "source": index_data["url"]}

@app.post("/query-stream")
async def query_index_stream(query: QueryInput, token: str = None):
    """Streaming version of query endpoint for real-time token generation"""
    username = get_current_user(token)
    
    if username not in user_sessions or query.identifier not in user_sessions[username]:
        raise HTTPException(status_code=404, detail="No index found for this identifier.")
    
    index_data = user_sessions[username][query.identifier]
    
    # Configure streaming query engine with custom prompts
    query_engine = index_data["index"].as_query_engine(
        text_qa_template=index_data.get("qa_prompt"),
        refine_template=index_data.get("refine_prompt"),
        streaming=True
    )
    
    async def generate_stream():
        """Generator function for streaming response"""
        try:
            # Get streaming response
            streaming_response = query_engine.query(query.query)
            
            # Stream tokens as they arrive
            for token in streaming_response.response_gen:
                # Format as Server-Sent Events (SSE)
                yield f"data: {json.dumps({'token': token})}\n\n"
            
            # Send completion signal
            yield f"data: {json.dumps({'done': True, 'source': index_data['url']})}\n\n"
            
            # Log query for analytics (after completion)
            client = get_mongo_client()
            db = client["userdb"]
            queries_collection = db["queries"]
            queries_collection.insert_one({
                "username": username,
                "identifier": query.identifier,
                "query": query.query,
                "timestamp": datetime.utcnow()
            })
            client.close()
            
        except Exception as e:
            error_msg = f"data: {json.dumps({'error': str(e)})}\n\n"
            yield error_msg
    
    return StreamingResponse(
        generate_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"  # Disable buffering in nginx
        }
    )

# --- User Feedback Routes ---
class FeedbackInput(BaseModel):
    query: str
    response: str
    identifier: str
    rating: int  # 1-5 stars
    comment: str = ""

@app.post("/feedback")
async def submit_feedback(feedback: FeedbackInput, token: str = None):
    """Submit user feedback on query responses"""
    username = get_current_user(token)
    
    if feedback.rating < 1 or feedback.rating > 5:
        raise HTTPException(status_code=400, detail="Rating must be between 1 and 5")
    
    client = get_mongo_client()
    db = client["userdb"]
    feedback_collection = db["feedback"]
    
    feedback_collection.insert_one({
        "username": username,
        "identifier": feedback.identifier,
        "query": feedback.query,
        "response": feedback.response,
        "rating": feedback.rating,
        "comment": feedback.comment,
        "timestamp": datetime.utcnow()
    })
    client.close()
    
    return {"message": "Feedback submitted successfully"}

@app.get("/feedback/stats")
async def get_feedback_stats(token: str = None):
    """Get feedback statistics for the current user"""
    username = get_current_user(token)
    
    client = get_mongo_client()
    db = client["userdb"]
    feedback_collection = db["feedback"]
    
    feedbacks = list(feedback_collection.find({"username": username}))
    
    if not feedbacks:
        client.close()
        return {"total_feedback": 0, "average_rating": 0}
    
    total = len(feedbacks)
    avg_rating = sum(f["rating"] for f in feedbacks) / total
    
    client.close()
    return {
        "total_feedback": total,
        "average_rating": round(avg_rating, 2),
        "rating_distribution": {
            "5_stars": len([f for f in feedbacks if f["rating"] == 5]),
            "4_stars": len([f for f in feedbacks if f["rating"] == 4]),
            "3_stars": len([f for f in feedbacks if f["rating"] == 3]),
            "2_stars": len([f for f in feedbacks if f["rating"] == 2]),
            "1_star": len([f for f in feedbacks if f["rating"] == 1])
        }
    }

@app.get("/user/indices")
async def get_user_indices(token: str = None):
    """Get all loaded indices for the current user"""
    username = get_current_user(token)
    
    if username not in user_sessions:
        return {"indices": []}
    
    indices = [
        {"identifier": key, "url": value["url"]}
        for key, value in user_sessions[username].items()
    ]
    
    return {"indices": indices}

# Redirect to docs by default
@app.get("/api/")
async def docs_redirect():
    return RedirectResponse(url="/docs")

@app.get("/")
async def docs_redirect():
    return RedirectResponse(url="/docs")