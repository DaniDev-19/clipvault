use std::{
    collections::HashMap,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use rusqlite::Connection;

pub struct AppState {
    pub database: Mutex<Connection>,
    pub active_network_scans: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl AppState {
    pub fn new(database: Connection) -> Self {
        Self {
            database: Mutex::new(database),
            active_network_scans: Mutex::new(HashMap::new()),
        }
    }
}
