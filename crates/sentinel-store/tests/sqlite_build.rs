//! The bundled SQLite is built with the options in .cargo/config.toml. A build that misses them works, and is slow.

#[test]
fn sqlite_is_built_without_its_global_memory_lock_and_extension_loading() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let options: Vec<String> = conn
        .prepare("PRAGMA compile_options")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for wanted in ["DEFAULT_MEMSTATUS=0", "DQS=0", "OMIT_LOAD_EXTENSION"] {
        assert!(options.iter().any(|o| o == wanted), "{wanted}: {options:?}");
    }
}
