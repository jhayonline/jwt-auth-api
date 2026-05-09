use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode};
use once_cell::sync::Lazy;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

static USERS: Lazy<Mutex<Vec<User>>> = Lazy::new(|| Mutex::new(Vec::new()));
static BLACKLIST: Lazy<Mutex<Vec<String>>> = Lazy::new(|| Mutex::new(Vec::new()));

#[derive(Debug, Clone)]
struct User {
    id: String,
    username: String,
    password_hash: String,
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

// helpers
fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string()
}

fn verify_password(password: &str, hash: &str) -> bool {
    let parsed_hash = PasswordHash::new(hash).unwrap();
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

fn create_token(user_id: &str) -> String {
    let secret = "mysuperdupersecretkey293878943274897";
    let expiration = (Utc::now() + Duration::hours(24)).timestamp() as usize;

    let claims = Claims {
        sub: user_id.to_string(),
        exp: expiration,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

fn extract_token(req: &Request) -> Option<String> {
    let headers = req.headers();
    let auth_value = headers.get("authorization")?;
    let auth_str = auth_value.to_str().ok()?;

    auth_str
        .strip_prefix("Bearer ")
        .map(|token| token.to_string())
}

#[handler]
async fn register(req: &mut Request, res: &mut Response) {
    let data: RegisterRequest = match req.parse_json().await {
        Ok(d) => d,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render("Invalid JSON");
            return;
        }
    };

    let mut users = USERS.lock().unwrap();
    if users.iter().any(|u| u.username == data.username) {
        res.status_code(StatusCode::CONFLICT);
        res.render("Username taken");
        return;
    }

    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username: data.username,
        password_hash: hash_password(&data.password),
    };

    users.push(user);

    res.status_code(StatusCode::CREATED);
    res.render("User registered");
}

#[handler]
async fn login(req: &mut Request, res: &mut Response) {
    let data: LoginRequest = match req.parse_json().await {
        Ok(d) => d,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render("Invalid JSON");
            return;
        }
    };

    let users = USERS.lock().unwrap();
    let user = match users.iter().find(|u| u.username == data.username) {
        Some(u) => u,
        None => {
            res.status_code(StatusCode::CONFLICT);
            res.render("Username taken");
            return;
        }
    };

    if !verify_password(&data.password, &user.password_hash) {
        res.status_code(StatusCode::UNAUTHORIZED);
        res.render("Invalid credentials");
        return;
    }

    let token = create_token(&user.id);
    res.render(Json(LoginResponse { token }));
}

#[handler]
async fn logout(req: &mut Request, res: &mut Response) {
    let token = match extract_token(req) {
        Some(t) => t,
        None => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render("Invalid or missing token");
            return;
        }
    };

    let mut blacklist = BLACKLIST.lock().unwrap();
    blacklist.push(token);

    res.render("Logged out");
}

#[handler]
fn hello() -> &'static str {
    "Hello Universe"
}

#[tokio::main]
async fn main() {
    let router = Router::new()
        .get(hello)
        .push(Router::with_path("register").post(register))
        .push(Router::with_path("login").post(login))
        .push(Router::with_path("logout").post(logout));

    let acceptor = TcpListener::new("0.0.0.0:8080").bind().await;

    println!("Server running on http://localhost:8080");

    Server::new(acceptor).serve(router).await;
}
