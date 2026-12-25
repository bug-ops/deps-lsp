//! A recording HTTP server standing in for every upstream behind `DEPS_CLI_TEST_HTTP_MIRROR`.
//! Paths are `/<real host>/<real path>`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Clone)]
struct Answer {
    status: u16,
    location: Option<String>,
    body: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) path: String,
    pub(crate) authorization: Option<String>,
}

#[derive(Default)]
struct Shared {
    routes: Mutex<HashMap<String, Answer>>,
    fallback: Mutex<Option<Answer>>,
    log: Mutex<Vec<Seen>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct Mock {
    url: String,
    shared: Arc<Shared>,
}

impl Mock {
    pub(crate) fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let shared = Arc::new(Shared::default());
        let state = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let state = Arc::clone(&state);
                std::thread::spawn(move || serve(stream, &state));
            }
        });
        Self { url, shared }
    }

    pub(crate) fn url(&self) -> String {
        self.url.clone()
    }

    fn set(&self, path: &str, status: u16, location: Option<String>, body: &str) -> &Self {
        let answer = Answer {
            status,
            location,
            body: body.to_owned(),
        };
        lock(&self.shared.routes).insert(path.to_owned(), answer);
        self
    }

    pub(crate) fn ok(&self, path: &str, body: &str) -> &Self {
        self.set(path, 200, None, body)
    }

    /// Answers every path without a route of its own.
    pub(crate) fn everything(&self, status: u16, location: Option<String>) -> &Self {
        *lock(&self.shared.fallback) = Some(Answer {
            status,
            location,
            body: String::new(),
        });
        self
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        lock(&self.shared.log).clone()
    }

    pub(crate) fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|seen| seen.path).collect()
    }

    pub(crate) fn clear(&self) {
        lock(&self.shared.log).clear();
    }
}

fn serve(stream: std::net::TcpStream, shared: &Shared) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let path = line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let (mut authorization, mut length) = (None, 0_usize);
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    lock(&shared.log).push(Seen {
        path: path.clone(),
        authorization,
    });
    let route = path.split('?').next().unwrap_or_default();
    let answer = lock(&shared.routes)
        .get(route)
        .cloned()
        .or_else(|| lock(&shared.fallback).clone())
        .unwrap_or(Answer {
            status: 404,
            location: None,
            body: String::new(),
        });
    let content_type = if answer.body.starts_with('<') {
        "text/html"
    } else {
        "application/json"
    };
    let location = answer
        .location
        .map_or_else(String::new, |to| format!("Location: {to}\r\n"));
    // A client that hung up is not a test failure.
    let _ = write!(
        reader.get_mut(),
        "HTTP/1.1 {} X\r\n{location}Content-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        answer.status,
        answer.body.len(),
        answer.body
    );
}
